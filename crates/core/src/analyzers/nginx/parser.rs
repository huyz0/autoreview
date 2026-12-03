use std::ops::Range;

pub(super) struct Block<'a> {
    pub name: &'a str,
    pub header_arguments: Vec<&'a str>,
    pub parent: Option<usize>,
    pub opening: Range<usize>,
    pub directives: Vec<Directive<'a>>,
}

pub(super) struct Directive<'a> {
    pub name: &'a str,
    pub arguments: Vec<&'a str>,
    pub span: Range<usize>,
}

pub(super) fn parse(source: &str) -> Option<Vec<Block<'_>>> {
    let mut tokens = Tokens { source, offset: 0 };
    let mut blocks = vec![Block {
        name: "",
        header_arguments: Vec::new(),
        parent: None,
        opening: 0..0,
        directives: Vec::new(),
    }];
    let mut current = 0;
    let mut words = Vec::new();
    let mut start = 0;
    while let Some((token, span)) = tokens.next()? {
        match token {
            Token::Word(word) => {
                if words.is_empty() {
                    start = span.start;
                }
                words.push(word);
            }
            Token::Semicolon => {
                let mut words = std::mem::take(&mut words).into_iter();
                blocks[current].directives.push(Directive {
                    name: words.next()?,
                    arguments: words.collect(),
                    span: start..span.end,
                });
            }
            Token::Open => {
                let name = *words.first()?;
                let header_arguments = words.iter().skip(1).copied().collect();
                words.clear();
                blocks.push(Block {
                    name,
                    header_arguments,
                    parent: Some(current),
                    opening: start..span.end,
                    directives: Vec::new(),
                });
                current = blocks.len() - 1;
            }
            Token::Close => {
                if !words.is_empty() {
                    return None;
                }
                current = blocks[current].parent?;
            }
        }
    }
    (current == 0 && words.is_empty()).then_some(blocks)
}

enum Token<'a> {
    Word(&'a str),
    Open,
    Close,
    Semicolon,
}

struct Tokens<'a> {
    source: &'a str,
    offset: usize,
}

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Option<Option<(Token<'a>, Range<usize>)>> {
        let bytes = self.source.as_bytes();
        loop {
            let Some(&next) = bytes.get(self.offset) else {
                return Some(None);
            };
            if next.is_ascii_whitespace() {
                self.offset += 1;
            } else if next == b'#' {
                self.offset += bytes[self.offset..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .unwrap_or(bytes.len() - self.offset);
            } else {
                break;
            }
        }

        let start = self.offset;
        self.offset += 1;
        let token = match bytes[start] {
            b'{' => Token::Open,
            b'}' => Token::Close,
            b';' => Token::Semicolon,
            quote @ (b'\'' | b'"') => {
                while let Some(&next) = bytes.get(self.offset) {
                    self.offset += 1;
                    if next == b'\\' {
                        bytes.get(self.offset)?;
                        self.offset += 1;
                    } else if next == quote {
                        if bytes.get(self.offset).is_some_and(|byte| {
                            !byte.is_ascii_whitespace() && !matches!(*byte, b';' | b'{' | b')')
                        }) {
                            return None;
                        }
                        let word = self.source.get(start + 1..self.offset - 1)?;
                        return Some(Some((Token::Word(word), start..self.offset)));
                    }
                }
                return None;
            }
            _ => {
                self.offset = start;
                while let Some(&next) = bytes.get(self.offset) {
                    if next.is_ascii_whitespace() || matches!(next, b'{' | b'}' | b';') {
                        break;
                    }
                    if next == b'\\' {
                        bytes.get(self.offset + 1)?;
                        self.offset += 2;
                    } else if bytes[self.offset..].starts_with(b"${") {
                        let end = bytes[self.offset + 2..]
                            .iter()
                            .position(|byte| *byte == b'}')?;
                        self.offset += end + 3;
                    } else {
                        self.offset += 1;
                    }
                }
                Token::Word(self.source.get(start..self.offset)?)
            }
        };
        Some(Some((token, start..self.offset)))
    }
}
