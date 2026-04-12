use std::fmt::format;

use jsonwebtoken::{DecodingKey, Validation, crypto::JwtVerifier, jwk::Jwk};
use serde::Deserialize;

const MDS_URL: &'static str = "https://mds3.fidoalliance.org/";

#[derive(Debug, Deserialize)]
struct Metadata {
    no: u64,
    #[serde(rename = "nextUpdate")]
    next_update: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cert_req = ureq::get("http://secure.globalsign.com/cacert/root-r3.crt").call()?;
    let cert = cert_req.body_mut().read_to_vec()?;

    let mut res = ureq::get(MDS_URL).call()?;

    let body = res.body_mut().read_to_string()?;

    std::fs::write("root.crt", &cert)?;

    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS256);

    validation.set_required_spec_claims::<&str>(&[]);
    validation.validate_exp = false;

    let headers = jsonwebtoken::decode_header(&body)?;

    let x5c = headers.x5c.ok_or("No certificate chain")?;
    let signing_cert = x5c.first().ok_or("No certificate found")?.as_str();
    let armored_cert = armor(signing_cert);

    let key = DecodingKey::from_rsa_pem(armored_cert.as_bytes())?;

    let token = jsonwebtoken::decode::<Metadata>(body, &key, &validation)?;

    println!("{token:#?}");

    Ok(())
}

fn armor(b64: &str) -> String {
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----")
}
