use aho_corasick::AhoCorasick;

#[derive(Clone)]
pub struct IdsEngine {
    ac: AhoCorasick,
}

impl IdsEngine {
    pub fn new(patterns: Vec<String>) -> self::IdsEngine {
        let ac = AhoCorasick::new(patterns).unwrap();
        IdsEngine { ac }
    }

    pub fn scan(&self, payload: &[u8]) -> bool {
        self.ac.find(payload).is_some()
    }
}
