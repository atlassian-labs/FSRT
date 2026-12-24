/// Matches URLs against a REST endpoint's path, such as `/rest/api/3/issue/{issueIdOrKey}/comment`.
///
/// Every scan builds one per endpoint, over a thousand in total, so this searches for the text
/// between the parameters instead of compiling a regular expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointPattern {
    /// The text around the parameters. The last one ends in `-`, which callers append to the URL.
    literals: Vec<String>,
}

impl EndpointPattern {
    pub fn new(path: &str) -> Self {
        let mut literals = Vec::new();
        let mut rest = path;
        while let Some((literal, parameter)) = rest.split_once('{') {
            literals.push(literal.to_owned());
            rest = parameter.split_once('}').map_or("", |(_, rest)| rest);
        }
        literals.push(format!("{rest}-"));
        Self { literals }
    }

    /// Whether `url` contains the endpoint's path, with any text in place of each parameter.
    pub fn is_match(&self, url: &str) -> bool {
        let mut rest = url;
        self.literals.iter().all(|literal| {
            let Some(start) = rest.find(literal.as_str()) else {
                return false;
            };
            rest = &rest[start + literal.len()..];
            true
        })
    }

    /// Orders patterns that match the same URL: the longest is the most specific. A parameter
    /// counts as two characters, whatever its name.
    pub fn specificity(&self) -> usize {
        let text: usize = self.literals.iter().map(String::len).sum();
        text + 2 * (self.literals.len() - 1)
    }
}

#[cfg(test)]
mod tests;
