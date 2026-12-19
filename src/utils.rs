use url::form_urlencoded;

/// Generates a query string from a url.
pub fn generate_query<'a>(url: &str, params: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    // The URL crate doesn't support relative paths for building queries,
    // so we have to do it like this unfortunately.
    let mut query = form_urlencoded::Serializer::new(String::new());
    
    for (key, value) in params {
        query.append_pair(key, value);
    }

    let mut new_string = String::from(url);

    new_string.push('?');
    new_string.push_str(&query.finish());

    new_string
}