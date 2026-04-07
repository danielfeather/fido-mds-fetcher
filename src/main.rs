use jsonwebtoken::{DecodingKey, Validation};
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

    let validation = Validation::new(jsonwebtoken::Algorithm::RS256);

    std::fs::write("blob.txt", &body)?;

    // let header = jsonwebtoken::decode_header(&body)?;

    // let Some(chain) = header.x5c_der()? else {
    //     return Err("No certificate chain provided".into());
    // };

    let key = DecodingKey::from_jwk(&cert);

    let token = jsonwebtoken::decode::<Metadata>(body, &key, &validation)?;

    println!("{token:#?}");

    Ok(())
}
