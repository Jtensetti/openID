-- Stop writers and verify a backup using the prior revision. Run as database owner.
BEGIN;
SET LOCAL ROLE openid_owner;
SET LOCAL search_path=openid,pg_catalog;
DO $$ BEGIN IF (SELECT version FROM schema_version) <> 7 THEN RAISE EXCEPTION 'unexpected schema'; END IF; END $$;

CREATE TABLE IF NOT EXISTS passport_evidence (
 credential text PRIMARY KEY REFERENCES profiles(credential) ON DELETE CASCADE,
 policy text NOT NULL CHECK(policy ~ '^[0-9a-f]{64}$'),
 signer_key text NOT NULL CHECK(signer_key ~ '^[0-9a-f]{64}$'), anchor_key text NOT NULL CHECK(anchor_key ~ '^[0-9a-f]{64}$'),
 cms_digest text NOT NULL, cms_signature text NOT NULL, signer_signature text NOT NULL, anchor_signature text NOT NULL);
CREATE TABLE IF NOT EXISTS passport_issuance(id integer PRIMARY KEY CHECK(id=1), policy text NOT NULL CHECK(policy ~ '^[0-9a-f]{64}$'),
 enabled integer NOT NULL CHECK(enabled IN (0,1)));
INSERT INTO passport_issuance VALUES(1,'60607fd9358f61e1b51d13448638eb2a37d3149285c7121610181a1237f2fcd0',0) ON CONFLICT(id) DO UPDATE SET enabled=0;
CREATE OR REPLACE FUNCTION require_passport_policy_v7(target text) RETURNS void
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
  PERFORM require_passport_policy_v7(NEW.id);
 END IF;
 IF TG_OP='INSERT' THEN
  PERFORM require_passport_policy_v7(NULL);
  IF EXISTS(SELECT 1 FROM enrollment_quarantine WHERE until_epoch>extract(epoch FROM clock_timestamp())) THEN
   RAISE EXCEPTION 'enrollment paused after restore'; END IF;
  IF NEW.state!='PENDING_REVIEW' OR NEW.expires IS NOT NULL OR NEW.decision IS NOT NULL
   OR abs(NEW.created-extract(epoch FROM clock_timestamp()))>60 THEN
   RAISE EXCEPTION 'pending credential required';
  END IF;
 ELSIF current_user!='openid_owner' AND NEW.state!='REVOKED' THEN
  RAISE EXCEPTION 'activation requires approval';
 ELSIF OLD.state='REVOKED' AND NEW.state!='REVOKED' THEN
  RAISE EXCEPTION 'revocation is permanent';
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION request_activation(target text, reference text, validity integer) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE c credentials; p profiles; proposal text; now_epoch bigint:=extract(epoch FROM clock_timestamp())::bigint;
BEGIN
 PERFORM require_passport_policy_v7(target);
 IF reference !~ '^[A-Za-z0-9_-]{8,80}$' OR validity NOT BETWEEN 1 AND 72 OR validity IS NULL THEN
  RAISE EXCEPTION 'invalid decision';
 END IF;
 SELECT * INTO c FROM credentials WHERE id=target FOR UPDATE;
 SELECT * INTO p FROM profiles WHERE credential=target;
 IF c.id IS NULL OR p.credential IS NULL OR c.state!='PENDING_REVIEW' OR c.created<now_epoch-86400
  OR p.document_expires<=now_epoch THEN RAISE EXCEPTION 'new proofing required'; END IF;
 IF EXISTS(SELECT 1 FROM activation_proposals WHERE credential=target AND expires>now_epoch AND approved_at IS NULL) THEN
  RAISE EXCEPTION 'proposal already pending'; END IF;
 proposal:=replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','');
 INSERT INTO activation_proposals VALUES(proposal,target,p.version,session_user,reference,validity,now_epoch,now_epoch+3600,NULL,NULL);
 INSERT INTO operator_events(actor,kind,credential,proposal) VALUES(session_user,'ACTIVATION_REQUESTED',target,proposal);
 RETURN proposal;
END $$;

CREATE OR REPLACE FUNCTION approve_activation(proposal_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,openid,pg_temp AS $$
DECLARE proposal activation_proposals; c credentials; p profiles; old_id text;
 now_epoch bigint:=extract(epoch FROM clock_timestamp())::bigint;
BEGIN
 SELECT * INTO proposal FROM activation_proposals WHERE id=proposal_id FOR UPDATE;
 PERFORM require_passport_policy_v7(proposal.credential);
 IF proposal.id IS NULL OR proposal.requester=session_user OR proposal.approved_at IS NOT NULL OR proposal.expires<=now_epoch THEN
  RAISE EXCEPTION 'independent unused approval required'; END IF;
 SELECT * INTO p FROM profiles WHERE credential=proposal.credential;
 IF p.credential IS NULL OR p.version!=proposal.profile_version OR p.document_expires<=now_epoch THEN
  RAISE EXCEPTION 'profile unavailable'; END IF;
 -- All replacements for one person use this order: person, then sorted credentials.
 PERFORM 1 FROM persons WHERE id=p.person FOR UPDATE;
 PERFORM 1 FROM credentials WHERE id IN (SELECT credential FROM profiles WHERE person=p.person) ORDER BY id FOR UPDATE;
 SELECT * INTO c FROM credentials WHERE id=proposal.credential;
 IF c.state!='PENDING_REVIEW' OR c.created<now_epoch-86400 THEN RAISE EXCEPTION 'new proofing required'; END IF;
 FOR old_id IN SELECT credential FROM profiles WHERE person=p.person AND credential!=c.id ORDER BY credential LOOP
  PERFORM revoke_credential(old_id);
 END LOOP;
 UPDATE credentials SET state='ACTIVE',expires=least(now_epoch+proposal.hours*3600,p.document_expires),decision=proposal.decision WHERE id=c.id;
 UPDATE activation_proposals SET approved_by=session_user,approved_at=now_epoch WHERE id=proposal_id;
 INSERT INTO events(credential,kind,time) VALUES(c.id,'ACTIVATED',now_epoch);
 INSERT INTO operator_events(actor,kind,credential,proposal) VALUES(session_user,'ACTIVATED',c.id,proposal_id);
END $$;
GRANT SELECT,INSERT ON passport_evidence TO openid_enroller;
GRANT SELECT ON passport_issuance TO openid_enroller;
GRANT SELECT ON passport_evidence,passport_issuance TO openid_backup;
GRANT EXECUTE ON FUNCTION require_passport_policy_v7(text) TO openid_enroller;
REVOKE ALL ON FUNCTION require_passport_policy_v7(text) FROM PUBLIC;
COMMIT;
