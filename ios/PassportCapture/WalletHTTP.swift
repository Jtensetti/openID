import Foundation

/// Shared by registration, signed wallet operations and the independent revocation service.
final class WalletHTTP {
    private let session: URLSession

    init(configuration: URLSessionConfiguration = .ephemeral, requestTimeout: TimeInterval = 60) {
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = requestTimeout
        configuration.timeoutIntervalForResource = requestTimeout * 1.5
        session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    }

    static func hasReleasePins(for host: String, info: [String: Any] = Bundle.main.infoDictionary ?? [:]) -> Bool {
        guard let ats = info["NSAppTransportSecurity"] as? [String: Any],
              let domains = ats["NSPinnedDomains"] as? [String: [String: Any]],
              let entries = domains[host]?["NSPinnedLeafIdentities"] as? [[String: String]] else { return false }
        let pins = entries.compactMap { entry -> Data? in
            guard let text = entry["SPKI-SHA256-BASE64"], let data = Data(base64Encoded: text),
                  data.count == 32 else { return nil }
            return data
        }
        return pins.count == entries.count && Set(pins).count >= 2
    }

    deinit { session.invalidateAndCancel() }

    func send(_ request: URLRequest, limit: Int, revocationFor origin: String? = nil) async throws -> (Data, Int) {
        guard let url = request.url, url.scheme == "https", request.httpMethod == "POST", limit > 0 else {
            throw WalletError.rejected
        }
        #if !targetEnvironment(simulator) || !DEBUG
        guard let host = url.host?.lowercased(), Self.hasReleasePins(for: host) else { throw WalletError.configuration }
        if let origin {
            guard url == (try RevocationProof.endpoint(for: origin)) else { throw WalletError.configuration }
        } else {
            // Only a configured wallet origin may receive wallet requests, including on private pairings.
            let walletOrigin = "https://" + host + (url.port.map { ":" + String($0) } ?? "")
            guard url.user == nil, url.password == nil,
                  (try? RevocationProof.endpoint(for: walletOrigin)) != nil else { throw WalletError.configuration }
        }
        #endif
        try Task.checkCancellation()
        let (stream, response) = try await session.bytes(for: request)
        // Cancel the transfer on every exit, including rejected headers and oversized chunked responses.
        defer { stream.task.cancel() }
        guard let http = response as? HTTPURLResponse, http.url == url,
              !(300...399).contains(http.statusCode) else { throw WalletError.rejected }
        if http.statusCode == 429 { throw WalletError.overloaded }
        guard http.mimeType?.lowercased() == "application/json",
              http.expectedContentLength <= Int64(limit) else { throw WalletError.rejected }
        var data = Data()
        for try await byte in stream {
            try Task.checkCancellation()
            guard data.count < limit else { throw WalletError.rejected }
            data.append(byte)
        }
        try Task.checkCancellation()
        return (data, http.statusCode)
    }
}

final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
