//! Safe Endpoint Agent - Ingest (mTLS agent-facing server).
//!
//! Phase 2 scaffold: terminates mutual TLS 1.3 itself (no TLS-terminating
//! proxy), serves `/enroll` on a separate listener, and derives agent identity
//! only from the client-cert SAN `spiffe://<trust-domain>/tenant/<id>/agent/<id>`.
//! Not yet implemented; the job acceptance core it will call lives in `agent`.
pub type Service = ();
