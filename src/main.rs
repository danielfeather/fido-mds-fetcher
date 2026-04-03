const MDS_URL: &'static str = "https://mds3.fidoalliance.org/";

fn main() {
    let Ok(mut res) = ureq::get(MDS_URL).call() else {
        println!("Error making request to FIDO Metadata Service");
        return;
    };

    let Ok(body) = res.body_mut().read_to_string() else {
        println!("Error reading body to string");
        return;
    };

    let Ok(token) = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(body) else {
        return;
    };

    println!("{:#?}", token)
}
