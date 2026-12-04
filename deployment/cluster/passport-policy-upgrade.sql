-- Stop writers and verify a backup using the prior revision. Run as database owner.
BEGIN;
SET LOCAL ROLE openid_owner;
SET LOCAL search_path=openid,pg_catalog;
DO $$ BEGIN IF (SELECT version FROM schema_version) <> 10 THEN RAISE EXCEPTION 'unexpected schema'; END IF; END $$;

CREATE TABLE IF NOT EXISTS passport_evidence (
 credential text PRIMARY KEY REFERENCES profiles(credential) ON DELETE CASCADE,
 policy text NOT NULL CHECK(policy ~ '^[0-9a-f]{64}$'),
 signer_key text NOT NULL CHECK(signer_key ~ '^[0-9a-f]{64}$'), anchor_key text NOT NULL CHECK(anchor_key ~ '^[0-9a-f]{64}$'),
 cms_digest text NOT NULL, cms_signature text NOT NULL, signer_signature text NOT NULL, anchor_signature text NOT NULL);
CREATE TABLE IF NOT EXISTS passport_issuance(id integer PRIMARY KEY CHECK(id=1), policy text NOT NULL CHECK(policy ~ '^[0-9a-f]{64}$'),
 enabled integer NOT NULL CHECK(enabled IN (0,1)));
INSERT INTO passport_issuance VALUES(1,'60607fd9358f61e1b51d13448638eb2a37d3149285c7121610181a1237f2fcd0',0) ON CONFLICT(id) DO UPDATE SET enabled=0;
CREATE OR REPLACE FUNCTION require_passport_policy_v10(target text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE control passport_issuance;
BEGIN
 SELECT * INTO STRICT control FROM passport_issuance WHERE id=1 FOR SHARE;
 IF control.enabled!=1 OR EXISTS(SELECT 1 FROM enrollment_quarantine WHERE until_epoch>extract(epoch FROM clock_timestamp()))
  OR (target IS NOT NULL AND NOT EXISTS(SELECT 1 FROM passport_evidence WHERE credential=target AND policy=control.policy)) THEN
  RAISE EXCEPTION 'passport issuance on hold or new proof required';
 END IF;
END $$;

CREATE OR REPLACE FUNCTION guard_credential() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,openid,pg_temp AS $$
BEGIN
 IF NEW.state!='REVOKED' THEN
  IF EXISTS(SELECT 1 FROM openid.erasure_subjects WHERE credential=NEW.id) THEN
   RAISE EXCEPTION 'key retired by rights decision'; END IF;
 END IF;
 IF TG_OP='UPDATE' AND NEW.state='ACTIVE' AND OLD.state IS DISTINCT FROM NEW.state THEN
  PERFORM require_passport_policy_v10(NEW.id);
 END IF;
 IF TG_OP='INSERT' THEN
  PERFORM require_passport_policy_v10(NULL);
  IF EXISTS(SELECT 1 FROM enrollment_quarantine WHERE until_epoch>extract(epoch FROM clock_timestamp())) THEN
   RAISE EXCEPTION 'enrollment paused after restore'; END IF;
  IF NEW.state!='PENDING_REVIEW' OR NEW.expires IS NOT NULL OR NEW.decision IS NOT NULL
   OR abs(NEW.created-extract(epoch FROM clock_timestamp()))>60 THEN
   RAISE EXCEPTION 'pending credential required';
  END IF;
 ELSIF current_user!='openid_owner' AND NEW.state='REVOKED'
  AND NOT EXISTS(SELECT 1 FROM external_revocations WHERE credential=NEW.id
   AND authority=(SELECT authority FROM continuity_config WHERE id=1)) THEN
  RAISE EXCEPTION 'independent revocation not confirmed';
 ELSIF current_user!='openid_owner' AND NEW.state!='REVOKED' THEN
  RAISE EXCEPTION 'activation requires approval';
 ELSIF OLD.state='REVOKED' AND NEW.state!='REVOKED' THEN
  RAISE EXCEPTION 'revocation is permanent';
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION request_activation(target text, reference text, validity integer) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE c credentials; p profiles; binding registry_bindings; contact notice_contacts; proposal text; now_epoch bigint:=extract(epoch FROM clock_timestamp())::bigint;
BEGIN
 PERFORM require_passport_policy_v10(target);
 IF reference !~ '^[A-Za-z0-9_-]{8,80}$' OR validity NOT BETWEEN 1 AND 72 OR validity IS NULL THEN
  RAISE EXCEPTION 'invalid decision';
 END IF;
 SELECT * INTO c FROM credentials WHERE id=target FOR UPDATE;
 SELECT * INTO p FROM profiles WHERE credential=target;
 SELECT * INTO binding FROM registry_bindings WHERE credential=target FOR UPDATE;
 now_epoch:=extract(epoch FROM clock_timestamp())::bigint;
 IF c.id IS NULL OR p.credential IS NULL OR c.state!='PENDING_REVIEW' OR c.created<now_epoch-86400
  OR p.document_expires<=now_epoch THEN RAISE EXCEPTION 'new proofing required'; END IF;
 IF binding.credential IS NULL OR binding.identity_kind='synthetic'
  OR binding.profile_version!=p.version
  OR binding.document_reference IS DISTINCT FROM (SELECT document_tag FROM persons WHERE id=p.person)
  OR binding.checked_at>now_epoch OR binding.valid_until<=now_epoch
 THEN RAISE EXCEPTION 'fresh registry evidence required'; END IF;
 SELECT * INTO contact FROM notice_contacts WHERE credential=target;
 IF contact.credential IS NULL THEN RAISE EXCEPTION 'separately verified contact required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM continuity_config WHERE id=1) THEN RAISE EXCEPTION 'continuity authority required'; END IF;
 IF EXISTS(SELECT 1 FROM activation_proposals WHERE credential=target AND expires>now_epoch
  AND approved_at IS NULL AND registry_reference=binding.evidence_reference) THEN
  RAISE EXCEPTION 'proposal already pending'; END IF;
 proposal:=replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','');
 INSERT INTO activation_proposals VALUES(proposal,target,p.version,session_user,reference,validity,now_epoch,now_epoch+3600,NULL,NULL,binding.evidence_reference,contact.contact_version);
 INSERT INTO operator_events(actor,kind,credential,proposal) VALUES(session_user,'ACTIVATION_REQUESTED',target,proposal);
 RETURN proposal;
END $$;

CREATE OR REPLACE FUNCTION approve_activation(proposal_id text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE v_proposal activation_proposals; p profiles; binding registry_bindings; intent text;
 now_epoch bigint;
BEGIN
 SELECT * INTO v_proposal FROM activation_proposals WHERE id=proposal_id FOR UPDATE;
 PERFORM require_passport_policy_v10(v_proposal.credential);
 now_epoch:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 IF v_proposal.id IS NULL OR v_proposal.requester=session_user OR v_proposal.approved_at IS NOT NULL
  OR v_proposal.expires<=now_epoch OR EXISTS(SELECT 1 FROM approval_intents i WHERE i.proposal=proposal_id) THEN
  RAISE EXCEPTION 'independent unused approval required'; END IF;
 PERFORM 1 FROM credentials WHERE id=v_proposal.credential AND state='PENDING_REVIEW' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'new proofing required'; END IF;
 SELECT * INTO p FROM profiles WHERE credential=v_proposal.credential;
 SELECT * INTO binding FROM registry_bindings WHERE credential=v_proposal.credential FOR UPDATE;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 IF p.credential IS NULL OR p.version!=v_proposal.profile_version OR p.document_expires<=now_epoch THEN
  RAISE EXCEPTION 'profile unavailable'; END IF;
 IF binding.credential IS NULL OR binding.identity_kind='synthetic'
  OR binding.evidence_reference IS DISTINCT FROM v_proposal.registry_reference
  OR binding.profile_version!=p.version
  OR binding.document_reference IS DISTINCT FROM (SELECT document_tag FROM persons WHERE id=p.person)
  OR binding.checked_at>now_epoch OR binding.valid_until<=now_epoch
 THEN RAISE EXCEPTION 'fresh unchanged registry evidence required'; END IF;
 IF v_proposal.contact_version IS DISTINCT FROM
  (SELECT contact_version FROM notice_contacts WHERE credential=v_proposal.credential) THEN
  RAISE EXCEPTION 'unchanged verified contact required'; END IF;
 IF v_proposal.expires<=now_epoch THEN RAISE EXCEPTION 'approval expired'; END IF;
 intent:=replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','');
 UPDATE activation_proposals SET expires=least(expires,now_epoch+300) WHERE id=proposal_id;
 INSERT INTO approval_intents VALUES(intent,proposal_id,v_proposal.credential,session_user,now_epoch,
  least(v_proposal.expires,now_epoch+300),NULL,NULL);
 INSERT INTO operator_events(actor,kind,credential,proposal)
  VALUES(session_user,'ACTIVATION_APPROVED',v_proposal.credential,proposal_id);
 RETURN intent;
END $$;

CREATE OR REPLACE FUNCTION activation_context(intent_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE item approval_intents; v_proposal activation_proposals; p profiles; c credentials;
 binding registry_bindings; now_epoch bigint; previous text[];
BEGIN
 SELECT * INTO item FROM approval_intents WHERE id=intent_id FOR UPDATE;
 IF item.id IS NULL THEN RAISE EXCEPTION 'approval intent unavailable'; END IF;
 IF item.completed_at IS NOT NULL THEN RETURN jsonb_build_object('completed',true); END IF;
 PERFORM require_passport_policy_v10(item.credential);
 SELECT * INTO v_proposal FROM activation_proposals WHERE id=item.proposal FOR UPDATE;
 SELECT * INTO p FROM profiles WHERE credential=item.credential;
 IF p.credential IS NULL THEN RAISE EXCEPTION 'profile unavailable'; END IF;
 -- The present person grouping is a document binding, not yet a cross-passport identity link.
 PERFORM 1 FROM persons WHERE id=p.person FOR UPDATE;
 PERFORM 1 FROM credentials WHERE id IN
  (SELECT credential FROM credential_persons WHERE person=p.person) ORDER BY id FOR UPDATE;
 SELECT * INTO c FROM credentials WHERE id=item.credential;
 SELECT * INTO p FROM profiles WHERE credential=item.credential;
 SELECT * INTO binding FROM registry_bindings WHERE credential=item.credential FOR UPDATE;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()))::bigint;
 IF item.expires<=now_epoch OR v_proposal.expires<=now_epoch OR v_proposal.approved_at IS NOT NULL
  OR item.approver=v_proposal.requester OR item.credential IS DISTINCT FROM v_proposal.credential
  OR p.credential IS NULL OR p.version IS DISTINCT FROM v_proposal.profile_version
  OR p.document_expires<=now_epoch THEN RAISE EXCEPTION 'approval or profile expired'; END IF;
 IF c.state!='PENDING_REVIEW' OR c.created<now_epoch-86400 THEN RAISE EXCEPTION 'new proofing required'; END IF;
 IF binding.credential IS NULL OR binding.identity_kind='synthetic'
  OR binding.evidence_reference IS DISTINCT FROM v_proposal.registry_reference
  OR binding.profile_version IS DISTINCT FROM p.version
  OR binding.document_reference IS DISTINCT FROM (SELECT document_tag FROM persons WHERE id=p.person)
  OR binding.checked_at>now_epoch OR binding.valid_until<=now_epoch
 THEN RAISE EXCEPTION 'fresh unchanged registry evidence required'; END IF;
 IF v_proposal.contact_version IS DISTINCT FROM
  (SELECT contact_version FROM notice_contacts WHERE credential=c.id) THEN
  RAISE EXCEPTION 'unchanged verified contact required'; END IF;
 SELECT coalesce(array_agg(credential ORDER BY credential),'{}'::text[]) INTO previous
  FROM credential_persons WHERE person=p.person AND credential!=c.id;
 RETURN jsonb_build_object('completed',false,'credential',c.id,'previous',previous,'confirmed',coalesce(
  (SELECT jsonb_agg(credential ORDER BY credential) FROM intent_revocations WHERE intent=intent_id),'[]'::jsonb));
END $$;
GRANT SELECT,INSERT ON passport_evidence TO openid_enroller;
GRANT SELECT ON passport_issuance TO openid_enroller;
GRANT SELECT ON passport_evidence,passport_issuance TO openid_backup;
GRANT EXECUTE ON FUNCTION require_passport_policy_v10(text) TO openid_enroller,openid_continuity;
DROP FUNCTION IF EXISTS require_passport_policy_v7(text);
REVOKE ALL ON FUNCTION require_passport_policy_v10(text) FROM PUBLIC;
COMMIT;
