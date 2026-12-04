import SwiftUI
import LocalAuthentication
import Security

@MainActor final class WalletModel: ObservableObject {
    @Published private(set) var configuration: ServerConfiguration?
    @Published private(set) var credential: LocalCredential?
    @Published private(set) var snapshot: WalletSnapshot?
    @Published private(set) var revocationProof: RevocationProof?
    @Published private(set) var unlocked = false
    @Published private(set) var busy = false
    @Published var error: String?
    @Published private(set) var statusMessage: String?
    @Published private(set) var decisionMessage: String?
    @Published var selectedTab = 0
    @Published var focusedRequest: WalletRequest?
    /// Shown beside the code field; a wrong code keeps the request open so the holder can try again.
    @Published private(set) var securityCodeMessage: String?
    @Published var registrationPresented = false
    @Published var settingsPresented = false
    private var vault: any CredentialVault
    @Published private(set) var environment: WalletEnvironment
    private let environmentVault: ((WalletEnvironment) -> any CredentialVault)?
    private let saveEnvironment: ((WalletEnvironment) -> Void)?
    @Published private(set) var confirmedRevocationID: String?
    private var context: LAContext?
    private var operationContext: LAContext?
    private var task: Task<Void, Never>?
    private var activeAction: String?
    private var generation = UUID()
    private var pendingLink: String?
    let verification = VerificationFlow()

    init(vault: any CredentialVault = SecureVault(), environment: WalletEnvironment = .original,
         environmentVault: ((WalletEnvironment) -> any CredentialVault)? = nil,
         saveEnvironment: ((WalletEnvironment) -> Void)? = nil) {
        self.vault = vault; self.environment = environment
        self.environmentVault = environmentVault; self.saveEnvironment = saveEnvironment
    }
    static func live() -> WalletModel {
        let selected = UserDefaults.standard.string(forKey: "tjipp.wallet.environment")
            .flatMap(WalletEnvironment.init(rawValue:)) ?? .original
        return WalletModel(vault: SecureVault(environment: selected), environment: selected,
            environmentVault: { SecureVault(environment: $0) },
            saveEnvironment: { UserDefaults.standard.set($0.rawValue, forKey: "tjipp.wallet.environment") })
    }
    var canSwitchEnvironment: Bool {
        environmentVault != nil && !verification.busy && (!busy || isRefreshingStatus)
    }
    func switchEnvironment(to selected: WalletEnvironment) throws {
        guard canSwitchEnvironment, selected != environment, let environmentVault else { throw WalletError.rejected }
        // Keep the old key, configuration, revocation proof and receipts in their original storage.
        // A server change never rebinds an existing key or abandons an in-flight write.
        lock()
        vault = environmentVault(selected); environment = selected
        saveEnvironment?(selected)
    }

    var credentialState: CredentialState? {
        if let credential, confirmedRevocationID == credential.id { return .revoked }
        return snapshot?.state
    }
    var canOfferRegistration: Bool {
        unlocked && configuration != nil && snapshot == nil && confirmedRevocationID == nil
    }
    var canResumeRegistration: Bool { canOfferRegistration && !busy && !verification.busy }
    var isRefreshingStatus: Bool { busy && activeAction == "snapshot" }
    func cancelStatusRefresh() {
        // Only a read may be abandoned. A write may have reached the server already.
        guard isRefreshingStatus else { return }
        generation = UUID(); task?.cancel(); activeAction = nil; busy = false
        pendingLink = nil; focusedRequest = nil
        statusMessage = "Statuskontrollen avbröts. Ingen ny status har hämtats. Registrering kräver att servern svarar."
    }
    var canForgetCredential: Bool {
        guard unlocked, !busy, !verification.busy, let credential else { return false }
        return confirmedRevocationID == credential.id
            || (snapshot?.credentialId == credential.id && snapshot?.state == .revoked)
    }

    var revocationSite: URL? {
        configuration.flatMap { try? RevocationProof.endpoint(for: $0.origin) }
    }
    var canRevoke: Bool {
        guard unlocked, credential != nil, !canForgetCredential else { return false }
        if !busy { return true }
        return revocationSite != nil && revocationProof != nil
            && Self.canInterruptForRevocation(activeAction)
    }
    static func canInterruptForRevocation(_ action: String?) -> Bool {
        action == "snapshot" || action == "inspect"
    }

    func unlock() {
        guard !busy else { return }
        busy = true; error = nil; statusMessage = nil; decisionMessage = nil
        let epoch = generation
        task = Task {
            defer {
                if generation == epoch {
                    busy = false
                    if unlocked, credential != nil { refresh() }
                }
            }
            do {
                let auth = LAContext(); context = auth
                guard try await auth.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Öppna ditt Tjipp") else { throw WalletError.cancelled }
                try Task.checkCancellation(); guard generation == epoch else { return }
                let saved = try vault.read("configuration", as: ServerConfiguration.self)
                let selected = try environment.initialConfiguration(saved: saved)
                configuration = try selected.map { try ServerConfiguration(origin: $0.origin, pairing: $0.pairing) }
                if saved == nil, let selected { try vault.save(selected, account: "configuration") }
                credential = try vault.read("credential", as: LocalCredential.self)
                guard credential == nil || configuration != nil else { throw WalletError.keyUnavailable }
                if let configuration = self.configuration, let credential,
                   let proof = try vault.read("revocation-" + credential.id, as: RevocationProof.self),
                   (try? proof.destination(for: credential.id, origin: configuration.origin)) != nil {
                    revocationProof = proof
                }
                unlocked = true
            } catch {
                if generation == epoch, !Self.wasCancelled(error) {
                    self.error = "Kunde inte låsa upp. Försök igen med Face ID, Touch ID eller din enhetskod."
                }
            }
        }
    }
    func lock() {
        generation = UUID(); task?.cancel(); context?.invalidate(); context = nil
        operationContext?.invalidate(); operationContext = nil
        verification.cancel(); snapshot = nil; credential = nil; configuration = nil; revocationProof = nil; confirmedRevocationID = nil
        focusedRequest = nil; registrationPresented = false; settingsPresented = false
        unlocked = false; busy = false; activeAction = nil; error = nil; statusMessage = nil; decisionMessage = nil
        securityCodeMessage = nil; pendingLink = nil
    }
    func saveConfiguration(origin: String, pairing: String) throws {
        guard unlocked, !busy, !verification.busy else { throw WalletError.rejected }
        let value = try ServerConfiguration(origin: origin, pairing: pairing)
        guard environment == .original || value.origin == environment.suggestedOrigin else { throw WalletError.rejected }
        // Only the pairing code may change after enrollment.
        if credential != nil, configuration?.origin != value.origin { throw WalletError.rejected }
        try vault.save(value, account: "configuration"); configuration = value; snapshot = nil
    }
    func beginRegistration() {
        guard unlocked, let configuration, !busy, !verification.busy else { error = "Lås upp och anslut till din server först."; return }
        guard canResumeRegistration else { error = "Det finns redan en registrering. Spärra den och ta sedan bort den gamla nyckeln innan du börjar om."; return }
        do {
            guard let context else { throw WalletError.keyUnavailable }
            if credential == nil { credential = try vault.createCredential(context: context) }
            guard let credential else { throw WalletError.keyUnavailable }
            verification.prepare(configuration: configuration, credential: credential,
                                 receipts: EnrollmentReceiptStore(vault: vault))
            statusMessage = nil; error = nil
            registrationPresented = true
        } catch { self.error = error.localizedDescription }
    }
    func refresh() {
        if let id = pendingLink { perform("inspect", inspectID: id) }
        else { perform("snapshot") }
    }
    func decide(_ request: WalletRequest, approve: Bool, securityCode: String? = nil) {
        // The code travels only with an approval the service asked to protect with it; rejecting never needs it.
        let code = approve && request.needsSecurityCode ? securityCode : nil
        if approve && request.needsSecurityCode && !(code.map(SecurityCode.valid) ?? false) {
            securityCodeMessage = "Skriv din säkerhetskod med sex siffror."; return
        }
        perform(approve ? (request.isSigning ? "sign" : "approve") : "reject", request: request, extra: code.map { ["pin": $0] } ?? [:])
    }
    /// Choose a code, or change it: the current code is then required and counted like any other attempt.
    func setSecurityCode(current: String?, new: String) {
        guard SecurityCode.valid(new), current.map(SecurityCode.valid) ?? true else { securityCodeMessage = "Koden ska vara sex siffror."; return }
        guard !SecurityCode.weak(new) else { securityCodeMessage = WalletError.securityCode("PIN_WEAK", nil).localizedDescription; return }
        var extra = ["newPin": new]
        if let current { extra["pin"] = current }
        perform("set-pin", extra: extra)
    }
    func clearSecurityCodeMessage() { securityCodeMessage = nil }
    func withdrawEnrollmentConsent(_ receiptID: String) {
        guard unlocked, !busy, !verification.busy, let configuration, let credential else { return }
        busy = true; activeAction = "withdraw-consent"; error = nil; statusMessage = nil
        let epoch = generation
        task = Task {
            defer { if generation == epoch { busy = false; activeAction = nil } }
            do {
                let receipts = EnrollmentReceiptStore(vault: vault)
                guard var receipt = try receipts.read(for: credential.id).first(where: { $0.id == receiptID }),
                      receipt.origin == configuration.origin else { throw WalletError.rejected }
                let auth = LAContext(); operationContext = auth
                defer { auth.invalidate(); if generation == epoch { operationContext = nil } }
                guard try await auth.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Återkalla ditt biometriska samtycke") else { throw WalletError.cancelled }
                try Task.checkCancellation(); guard generation == epoch else { return }
                let payload = try receipt.withdrawalPayload()
                let signature = try vault.sign(payload, credential: credential, context: auth)
                let result = try await WalletAPI(configuration: configuration).postObject("/native/withdraw", body:
                    ["publicKey":credential.publicKey.base64EncodedString(), "payload":payload.base64EncodedString(), "signature":signature.base64EncodedString()])
                try Task.checkCancellation(); guard generation == epoch else { return }
                guard result["withdrawn"] as? Bool == true, result["receipt"] as? String == receipt.id else { throw WalletError.rejected }
                receipt.state = .withdrawn; try receipts.save(receipt)
                statusMessage = "Återkallelsen är bekräftad."
            } catch {
                if generation == epoch, !Self.wasCancelled(error) {
                    self.error = "Återkallelsen kunde inte bekräftas. Försök igen när servern är tillgänglig. Om felet kvarstår, kontakta den ansvarige i kvittot."
                }
            }
        }
    }
    func revoke() {
        guard let configuration, let proof = revocationProof else { perform("revoke"); return }
        guard canRevoke, let credential else { return }
        // Only a read-only status request may be cancelled. A pending approval
        // must finish; cancelling its local Task cannot undo a server decision.
        if busy {
            generation = UUID(); task?.cancel(); pendingLink = nil
            focusedRequest = nil
        }
        busy = true; activeAction = "revoke"; error = nil; statusMessage = nil
        let epoch = generation
        task = Task {
            defer { if generation == epoch { busy = false; activeAction = nil } }
            do {
                let endpoint = try proof.destination(for: credential.id, origin: configuration.origin)
                let auth = LAContext(); operationContext = auth
                defer { auth.invalidate(); if generation == epoch { operationContext = nil } }
                guard try await auth.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Spärra ditt ID permanent") else { throw WalletError.cancelled }
                try Task.checkCancellation(); guard generation == epoch else { return }
                var request = URLRequest(url: endpoint)
                request.httpMethod = "POST"; request.timeoutInterval = 20
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.setValue("application/json", forHTTPHeaderField: "Accept")
                request.httpBody = try JSONSerialization.data(withJSONObject: ["credential": credential.id, "token": proof.token, "confirm": true])
                let (data, status) = try await WalletHTTP().send(request, limit: 4096, revocationFor: configuration.origin)
                try Task.checkCancellation(); guard generation == epoch else { return }
                guard status == 200, let receipt = try JSONSerialization.jsonObject(with: data) as? [String: String],
                      receipt["credential"] == credential.id, receipt["state"] == "REVOKED" else { throw WalletError.unavailable }
                confirmedRevocationID = credential.id
                snapshot = nil; focusedRequest = nil
                statusMessage = "Ditt ID är spärrat permanent. Under Inställningar kan du nu ta bort den spärrade nyckeln och sedan registrera ett nytt ID med passet."
            } catch {
                if generation == epoch, !Self.wasCancelled(error) {
                    self.error = "Spärren kunde inte bekräftas. Kontrollera internetanslutningen och försök igen. Att radera appen spärrar inte ditt ID."
                }
            }
        }
    }
    private func perform(_ action: String, request: WalletRequest? = nil, inspectID: String? = nil, extra: [String: String] = [:]) {
        guard unlocked, !busy, let configuration, let credential else { return }
        // A permanent revocation confirmed by the separate authority must not
        // be replaced by an older verifier response, including EXPIRED.
        guard confirmedRevocationID != credential.id else { return }
        if let request, request.expired {
            focusedRequest = nil
            error = "QR-koden har gått ut. Starta en ny inloggning på testsidan och skanna den nya koden."
            return
        }
        busy = true; activeAction = action; error = nil; statusMessage = nil; decisionMessage = nil; securityCodeMessage = nil
        let epoch = generation
        task = Task {
            defer {
                if generation == epoch {
                    busy = false; activeAction = nil
                    if pendingLink != nil { refresh() }
                }
            }
            do {
                let api = WalletAPI(configuration: configuration, requestTimeout: action == "snapshot" ? 10 : 60)
                let challenge = try await api.post("/wallet/challenge", body: ["credentialId": credential.id,
                    "action": action, "requestId": (request?.id ?? inspectID) as Any? ?? NSNull()], as: DeviceChallenge.self)
                let bytes = try challenge.validatedBytes(configuration: configuration, credentialID: credential.id, action: action, request: request, inspectID: inspectID)
                try Task.checkCancellation(); guard generation == epoch else { return }
                let auth: LAContext
                if ["snapshot", "inspect"].contains(action), let current = context { auth = current }
                else {
                    auth = LAContext()
                    operationContext = auth
                    guard try await auth.evaluatePolicy(.deviceOwnerAuthentication, localizedReason:
                        action == "revoke" ? "Spärra ditt ID permanent" : action == "set-pin" ? "Spara säkerhetskoden för Tjipp"
                        : action == "sign" ? "Skriv under för \(request?.relyingParty ?? "Tjipp")" : "Bekräfta ditt val för \(request?.relyingParty ?? "Tjipp")") else { throw WalletError.cancelled }
                }
                defer { if !["snapshot", "inspect"].contains(action) { auth.invalidate() } }
                try Task.checkCancellation(); guard generation == epoch else { return }
                var signed = bytes
                var body: [String: Any] = ["challengeId": challenge.id]
                if DeviceChallenge.usesCode(action, request?.verification) {
                    var random = [UInt8](repeating: 0, count: 32)
                    guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else {
                        throw WalletError.rejected
                    }
                    signed = try DeviceChallenge.codeBytes(bytes, nonce: Data(random), codes: extra)
                    body["codeNonce"] = random.map { String(format: "%02x", $0) }.joined()
                    for (key, value) in extra { body[key] = value }
                } else if !extra.isEmpty { throw WalletError.rejected }
                body["signature"] = try vault.sign(signed, credential: credential, context: auth).base64EncodedString()
                let result = try await api.post("/wallet/execute", body: body, as: WalletSnapshot.self)
                try result.validate(for: credential.id)
                try Task.checkCancellation(); guard generation == epoch else { return }
                if let code = result.revocationCode, let endpoint = try? RevocationProof.endpoint(for: configuration.origin) {
                    let proof = RevocationProof(origin: configuration.origin, code: code, authorityURL: endpoint.absoluteString)
                    _ = try proof.destination(for: credential.id, origin: configuration.origin)
                    try vault.save(proof, account: "revocation-" + credential.id)
                    revocationProof = proof
                }
                // Choosing a code from inside an open request returns to that request.
                snapshot = result; if action != "set-pin" { focusedRequest = nil }
                if action == "approve" { decisionMessage = "Ditt godkännande har skickats. Gå tillbaka till testsidan för att se om inloggningen är klar." }
                if action == "sign" { decisionMessage = "Din underskrift har skickats. Gå tillbaka till tjänsten för att se att dokumentet är underskrivet." }
                if action == "set-pin" { statusMessage = "Din säkerhetskod är sparad. Tjänster kan nu kräva den för stora åtaganden." }
                if action == "reject" { decisionMessage = request?.isSigning == true ? "Du avböjde underskriften. Ingenting har skrivits under." : "Du nekade legitimeringen. Vill du försöka igen, starta en ny inloggning på testsidan." }
                if let link = inspectID {
                    focusedRequest = result.requests.first { $0.id == link }
                    if pendingLink == link { pendingLink = nil }
                    if focusedRequest == nil { self.error = "Begäran är inte längre tillgänglig. Starta en ny inloggning på testsidan och skanna den nya QR-koden." }
                }
            } catch {
                if generation == epoch, let walletError = error as? WalletError, case .securityCode(let code, _) = walletError {
                    // The server counted the attempt and returned how many remain; the request stays open for a retry.
                    securityCodeMessage = error.localizedDescription
                    if code == "PIN_LOCKED" { focusedRequest = nil; self.error = error.localizedDescription; refreshAfterBusy(epoch: epoch) }
                    return
                }
                if generation == epoch {
                    if pendingLink == inspectID { pendingLink = nil }
                    if Self.wasCancelled(error) { return }
                    snapshot = nil; focusedRequest = nil
                    let message = Self.failureMessage(action: action, error: error)
                    if action == "snapshot" { statusMessage = message }
                    else { self.error = message }
                }
            }
        }
    }
    /// A locked code changes the holder's status; fetch it once the failed operation has finished.
    private func refreshAfterBusy(epoch: UUID) {
        Task { [weak self] in
            while self?.generation == epoch && self?.busy == true { try? await Task.sleep(nanoseconds: 50_000_000) }
            guard self?.generation == epoch else { return }
            self?.perform("snapshot")
        }
    }
    static func wasCancelled(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let value = error as? LAError { return [.userCancel, .systemCancel, .appCancel].contains(value.code) }
        if let value = error as? WalletError, case .cancelled = value { return true }
        return false
    }
    static func failureMessage(action: String, error: Error) -> String {
        if action == "snapshot" {
            return "Kunde inte hämta aktuell status. Kontrollera internetanslutningen och att servern är tillgänglig. Tryck sedan på Hämta status. En sparad spärrkod kan användas även när testservern är stängd."
        }
        if action == "inspect", let value = error as? WalletError, case .rejected = value {
            return "Begäran kunde inte öppnas. Den kan ha gått ut eller avslutats, eller ditt ID kan vara inaktivt. Hämta status under Mitt ID. Om ditt ID är aktivt, starta en ny inloggning på testsidan."
        }
        if let value = error as? WalletError, case .securityCode = value { return value.localizedDescription }
        if ["approve", "sign", "reject", "revoke", "set-pin"].contains(action) {
            return "Vi kunde inte bekräfta att ditt val registrerades. Hämta status under Mitt ID och kontrollera Aktivitet innan du försöker igen."
        }
        return "Kunde inte nå tjänsten. Kontrollera internetanslutningen och försök sedan igen."
    }
    func open(_ url: URL) {
        guard let id = RequestLink.identifier(url) else { error = "Länken är inte en giltig Tjipp-begäran."; return }
        pendingLink = id; selectedTab = 1
        if unlocked { refresh() }
    }
    func enrollmentReceipts() throws -> [EnrollmentReceipt] {
        guard unlocked, let credential else { return [] }
        return try EnrollmentReceiptStore(vault: vault).read(for: credential.id)
    }
    func forgetRevokedCredential() throws {
        guard canForgetCredential, let old = credential else { throw WalletError.rejected }
        // Keep the revocation proof if deleting the key fails. A leftover proof
        // after successful removal can only revoke an already revoked ID.
        try vault.remove("credential")
        verification.cancel(); credential = nil; snapshot = nil; revocationProof = nil; confirmedRevocationID = nil
        focusedRequest = nil; pendingLink = nil; statusMessage = nil; decisionMessage = nil; error = nil
        securityCodeMessage = nil; selectedTab = 0
        try? vault.remove("revocation-" + old.id)
        try? vault.remove("enrollment-" + old.id)
    }

    #if DEBUG && targetEnvironment(simulator)
    func configureWaitingStatusPreview() {
        busy = true; activeAction = "snapshot"; statusMessage = nil
        task = Task { try? await Task.sleep(nanoseconds: 60_000_000_000) }
    }
    /// Synthetic UI/unit-test state only; never compiled into device builds.
    func configureRecoveryPreview(credential: LocalCredential?, state: CredentialState? = nil,
                                  statusError: Error? = nil, confirmedRevocation: Bool = false,
                                  identity: PassportIdentity? = nil) {
        configuration = try! ServerConfiguration(origin: "https://synthetic.invalid", pairing: String(repeating: "x", count: 43))
        self.credential = credential; unlocked = true; context = LAContext()
        if let credential, let state {
            snapshot = WalletSnapshot(credentialId: credential.id, state: state, createdAt: 1, expiresAt: nil,
                requests: [], events: [], environment: "PRIVATE_PILOT", legalIdentityIssued: false, identity: identity)
        }
        statusMessage = statusError.map { Self.failureMessage(action: "snapshot", error: $0) }
        confirmedRevocationID = confirmedRevocation ? credential?.id : nil
    }
    #endif
}
