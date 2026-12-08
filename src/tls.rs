//! Attach the verified TLS leaf certificate's identity to each HTTP connection.
use crate::auth::{PeerIdentity, Registry};
use axum::{Extension, middleware::AddExtension};
use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{future::Future, io, path::Path, pin::Pin, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tower::Layer;
use x509_parser::prelude::{X509Certificate, X509Error};

/// Verify one supplied certificate signature, without performing path validation.
pub(crate) fn verify_chain_link(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), X509Error> {
    use x509_parser::asn1_rs::oid;

    let sig = &child.signature_algorithm;
    let key = issuer.public_key();
    // RFC 9881 uses the same identifier, without parameters, for the issuer's
    // public key and the signature. x509-parser handles the other algorithms.
    let algorithm = if sig.algorithm == oid!(2.16.840.1.101.3.4.3.17) {
        &aws_lc_rs::signature::ML_DSA_44
    } else if sig.algorithm == oid!(2.16.840.1.101.3.4.3.18) {
        &aws_lc_rs::signature::ML_DSA_65
    } else if sig.algorithm == oid!(2.16.840.1.101.3.4.3.19) {
        &aws_lc_rs::signature::ML_DSA_87
    } else {
        return child.verify_signature(Some(key));
    };
    if *sig != child.tbs_certificate.signature
        || sig.parameters.is_some()
        || key.algorithm != *sig
        || child.signature_value.unused_bits != 0
        || key.subject_public_key.unused_bits != 0
    {
        return Err(X509Error::SignatureVerificationError);
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(algorithm, &key.subject_public_key.data)
        .verify(child.tbs_certificate.as_ref(), &child.signature_value.data)
        .map_err(|_| X509Error::SignatureVerificationError)
}

pub fn config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<RustlsConfig, Box<dyn std::error::Error>> {
    let certificates = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let private_key = PrivateKeyDer::from_pem_file(key)?;
    let builder = ServerConfig::builder();
    let builder = if let Some(path) = client_ca {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(path)? {
            roots.add(cert?)?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_single_cert(certificates, private_key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

#[derive(Clone)]
pub struct IdentityAcceptor {
    inner: RustlsAcceptor,
    registry: Option<Arc<Registry>>,
}
impl IdentityAcceptor {
    pub fn new(config: RustlsConfig, registry: Option<Arc<Registry>>) -> Self {
        Self {
            inner: RustlsAcceptor::new(config),
            registry,
        }
    }
}
impl<S: Send + 'static> Accept<TcpStream, S> for IdentityAcceptor {
    type Stream = TlsStream<TcpStream>;
    type Service = AddExtension<S, PeerIdentity>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;
    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let future = self.inner.accept(stream, service);
        let registry = self.registry.clone();
        Box::pin(async move {
            // Rustls validates the chain, validity, usage, and proof of possession
            // before exposing a peer certificate here.
            let (stream, service) = future.await?;
            let identity = registry.as_ref().and_then(|r| {
                let cert = stream.get_ref().1.peer_certificates()?.first()?;
                r.identify(cert.as_ref()).ok()
            });
            Ok((stream, Extension(PeerIdentity(identity)).layer(service)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, Issuer, KeyPair};
    use x509_parser::{asn1_rs::Any, parse_x509_certificate};

    #[test]
    fn mldsa_signatures_bind_algorithm_key_and_signed_bytes() {
        for alg in [
            &rcgen::PKCS_ML_DSA_44,
            &rcgen::PKCS_ML_DSA_65,
            &rcgen::PKCS_ML_DSA_87,
        ] {
            let params = CertificateParams::new(vec![]).unwrap();
            let key = KeyPair::generate_for(alg).unwrap();
            let ca = params.self_signed(&key).unwrap();
            let issuer = Issuer::new(params, key);
            let leaf_key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(vec![])
                .unwrap()
                .signed_by(&leaf_key, &issuer)
                .unwrap();
            let (_, mut ca) = parse_x509_certificate(ca.der()).unwrap();
            let (_, mut leaf) = parse_x509_certificate(leaf.der()).unwrap();
            assert!(verify_chain_link(&leaf, &ca).is_ok());

            let other_key = KeyPair::generate_for(alg).unwrap();
            let other = CertificateParams::new(vec![])
                .unwrap()
                .self_signed(&other_key)
                .unwrap();
            let (_, other) = parse_x509_certificate(other.der()).unwrap();
            assert!(verify_chain_link(&leaf, &other).is_err());
            let key_algorithm = ca.tbs_certificate.subject_pki.algorithm.clone();
            ca.tbs_certificate.subject_pki.algorithm.algorithm = "1.3.101.112".parse().unwrap();
            assert!(verify_chain_link(&leaf, &ca).is_err());
            ca.tbs_certificate.subject_pki.algorithm = key_algorithm;
            ca.tbs_certificate.subject_pki.algorithm.parameters =
                Some(Any::from_tag_and_data(x509_parser::asn1_rs::Tag::Null, &[]));
            assert!(verify_chain_link(&leaf, &ca).is_err());
            ca.tbs_certificate.subject_pki.algorithm.parameters = None;
            ca.tbs_certificate
                .subject_pki
                .subject_public_key
                .unused_bits = 1;
            assert!(verify_chain_link(&leaf, &ca).is_err());
            ca.tbs_certificate
                .subject_pki
                .subject_public_key
                .unused_bits = 0;
            leaf.signature_value.unused_bits = 1;
            assert!(verify_chain_link(&leaf, &ca).is_err());
            leaf.signature_value.unused_bits = 0;
            leaf.signature_value.data.to_mut()[0] ^= 1;
            assert!(verify_chain_link(&leaf, &ca).is_err());
            leaf.signature_value.data.to_mut()[0] ^= 1;
            leaf.tbs_certificate.signature.algorithm = "1.3.101.112".parse().unwrap();
            assert!(verify_chain_link(&leaf, &ca).is_err());
            leaf.tbs_certificate.signature = leaf.signature_algorithm.clone();
            leaf.signature_algorithm.parameters =
                Some(Any::from_tag_and_data(x509_parser::asn1_rs::Tag::Null, &[]));
            leaf.tbs_certificate.signature = leaf.signature_algorithm.clone();
            assert!(verify_chain_link(&leaf, &ca).is_err());
        }
    }

    #[test]
    fn classical_signatures_delegate_to_x509_parser() {
        let params = CertificateParams::new(vec![]).unwrap();
        let key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let issuer = Issuer::new(params, key);
        let leaf = CertificateParams::new(vec![])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        let (_, ca) = parse_x509_certificate(ca.der()).unwrap();
        let (_, mut leaf) = parse_x509_certificate(leaf.der()).unwrap();
        assert!(leaf.verify_signature(Some(ca.public_key())).is_ok());
        assert!(verify_chain_link(&leaf, &ca).is_ok());
        leaf.signature_value.data.to_mut()[0] ^= 1;
        assert!(leaf.verify_signature(Some(ca.public_key())).is_err());
        assert!(verify_chain_link(&leaf, &ca).is_err());
    }
}
