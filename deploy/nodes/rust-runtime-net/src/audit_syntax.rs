//! A deliberately small, explicitly parsed Python3.7-compatible grammar.
//! It never rewrites a pattern or falls back after an unsupported construct.

use crate::RuntimeNetError;

const MAX_DEPTH: usize = 16;
const MAX_COST: usize = 16 * 1024;
const MAX_REPEAT: usize = 128;

pub(super) fn validate(pattern: &str) -> Result<usize, RuntimeNetError> {
    if !pattern.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(RuntimeNetError::AuditUnsupported);
    }
    let mut parser = Parser {
        bytes: pattern.as_bytes(),
        position: 0,
        captures: 0,
    };
    let cost = parser.expression(0)?;
    if parser.position != parser.bytes.len() {
        return Err(RuntimeNetError::AuditUnsupported);
    }
    Ok(cost.max(1))
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    captures: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn take(&mut self) -> Result<u8, RuntimeNetError> {
        let byte = self.peek().ok_or(RuntimeNetError::AuditUnsupported)?;
        self.position += 1;
        Ok(byte)
    }

    fn expression(&mut self, depth: usize) -> Result<usize, RuntimeNetError> {
        if depth > MAX_DEPTH {
            return Err(RuntimeNetError::Limit);
        }
        let mut cost = 1usize;
        while let Some(byte) = self.peek() {
            if byte == b')' {
                break;
            }
            if byte == b'|' {
                self.position += 1;
                cost = bounded_add(cost, 1)?;
                continue;
            }
            let (mut atom_cost, repeatable) = self.atom(depth)?;
            if matches!(self.peek(), Some(b'*' | b'+' | b'?' | b'{')) {
                if !repeatable {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                let repeat = self.repeat()?;
                atom_cost = atom_cost
                    .checked_mul(repeat.max(1))
                    .filter(|cost| *cost <= MAX_COST)
                    .ok_or(RuntimeNetError::Limit)?;
                if self.peek() == Some(b'?') {
                    self.position += 1;
                }
                // Possessive or duplicate quantifiers are not Python3.7 syntax.
                if matches!(self.peek(), Some(b'*' | b'+' | b'?' | b'{')) {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
            }
            cost = bounded_add(cost, atom_cost)?;
        }
        Ok(cost)
    }

    fn atom(&mut self, depth: usize) -> Result<(usize, bool), RuntimeNetError> {
        let start = self.position;
        match self.take()? {
            b'(' => {
                let mut repeatable = true;
                if self.peek() == Some(b'?') {
                    self.position += 1;
                    match self.take()? {
                        b':' => {}
                        b'=' | b'!' => repeatable = false,
                        flag @ (b'i' | b'm' | b's' | b'-') => {
                            let global = self.flags(flag)?;
                            if global {
                                if start != 0 || depth != 0 {
                                    return Err(RuntimeNetError::AuditUnsupported);
                                }
                                return Ok((1, false));
                            }
                        }
                        _ => return Err(RuntimeNetError::AuditUnsupported),
                    }
                } else {
                    self.captures += 1;
                    if self.captures > 64 {
                        return Err(RuntimeNetError::Limit);
                    }
                }
                let cost = self.expression(depth + 1)?;
                if self.take()? != b')' {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                Ok((cost, repeatable))
            }
            b'[' => Ok((self.class()?, true)),
            b'\\' => {
                let (_, assertion) = self.escape(false)?;
                Ok((1, !assertion))
            }
            b'^' | b'$' => Ok((1, false)),
            b'*' | b'+' | b'?' | b'{' | b'}' | b']' | b')' | b'|' => {
                Err(RuntimeNetError::AuditUnsupported)
            }
            _ => Ok((1, true)),
        }
    }

    fn flags(&mut self, first: u8) -> Result<bool, RuntimeNetError> {
        let mut seen = 0u8;
        let mut negative = false;
        let mut minus_flags = 0;
        let mut next = first;
        loop {
            if next == b'-' && !negative {
                negative = true;
            } else {
                let bit = match next {
                    b'i' => 1,
                    b'm' => 2,
                    b's' => 4,
                    _ => return Err(RuntimeNetError::AuditUnsupported),
                };
                if seen & bit != 0 {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                seen |= bit;
                if negative {
                    minus_flags += 1;
                }
            }
            next = self.take()?;
            if next == b':' || next == b')' {
                if seen == 0 || (negative && minus_flags == 0) || (next == b')' && negative) {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                return Ok(next == b')');
            }
        }
    }

    fn repeat(&mut self) -> Result<usize, RuntimeNetError> {
        match self.take()? {
            b'*' | b'+' => Ok(4),
            b'?' => Ok(1),
            b'{' => {
                let minimum = self.integer()?;
                let maximum = match self.take()? {
                    b'}' => return Ok(minimum),
                    b',' => {
                        if self.peek() == Some(b'}') {
                            self.position += 1;
                            return Ok(minimum.max(4));
                        }
                        self.integer()?
                    }
                    _ => return Err(RuntimeNetError::AuditUnsupported),
                };
                if self.take()? != b'}' || maximum < minimum {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                Ok(maximum)
            }
            _ => Err(RuntimeNetError::AuditUnsupported),
        }
    }

    fn integer(&mut self) -> Result<usize, RuntimeNetError> {
        let start = self.position;
        let mut value = 0usize;
        while let Some(byte @ b'0'..=b'9') = self.peek() {
            self.position += 1;
            value = value * 10 + usize::from(byte - b'0');
            if value > MAX_REPEAT {
                return Err(RuntimeNetError::Limit);
            }
        }
        if self.position == start {
            return Err(RuntimeNetError::AuditUnsupported);
        }
        Ok(value)
    }

    fn class(&mut self) -> Result<usize, RuntimeNetError> {
        if self.peek() == Some(b'^') {
            self.position += 1;
        }
        let mut cost = 0;
        while self.peek() != Some(b']') {
            let start = self.class_atom(cost == 0)?;
            cost += 1;
            if self.peek() == Some(b'-') && self.bytes.get(self.position + 1) != Some(&b']') {
                self.position += 1;
                let end = self.class_atom(false)?;
                if !matches!((start, end), (Some(a), Some(b)) if a <= b) {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
            }
        }
        if cost == 0 || self.take()? != b']' {
            return Err(RuntimeNetError::AuditUnsupported);
        }
        Ok(cost)
    }

    fn class_atom(&mut self, first: bool) -> Result<Option<u8>, RuntimeNetError> {
        match self.take()? {
            b'\\' => self.escape(true).map(|(value, _)| value),
            b'[' | b']' | b'&' | b'~' | b'|' => Err(RuntimeNetError::AuditUnsupported),
            b'-' if !first && self.peek() != Some(b']') => Err(RuntimeNetError::AuditUnsupported),
            byte => Ok(Some(byte)),
        }
    }

    fn escape(&mut self, in_class: bool) -> Result<(Option<u8>, bool), RuntimeNetError> {
        let byte = self.take()?;
        match byte {
            // Python 3.7 treats these as literals; fancy-regex gives them word
            // boundary semantics outside a class. Do not rewrite the pattern.
            b'<' | b'>' if !in_class => Err(RuntimeNetError::AuditUnsupported),
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => Ok((None, false)),
            b'b' | b'A' if !in_class => Ok((None, true)),
            b'a' => Ok((Some(7), false)),
            b'f' => Ok((Some(12), false)),
            b'n' => Ok((Some(10), false)),
            b'r' => Ok((Some(13), false)),
            b't' => Ok((Some(9), false)),
            b'v' => Ok((Some(11), false)),
            b'x' => {
                let hi = char::from(self.take()?)
                    .to_digit(16)
                    .ok_or(RuntimeNetError::AuditUnsupported)?;
                let lo = char::from(self.take()?)
                    .to_digit(16)
                    .ok_or(RuntimeNetError::AuditUnsupported)?;
                let value = (hi * 16 + lo) as u8;
                if !value.is_ascii() {
                    return Err(RuntimeNetError::AuditUnsupported);
                }
                Ok((Some(value), false))
            }
            byte if !byte.is_ascii_alphanumeric() => Ok((Some(byte), false)),
            _ => Err(RuntimeNetError::AuditUnsupported),
        }
    }
}

fn bounded_add(left: usize, right: usize) -> Result<usize, RuntimeNetError> {
    left.checked_add(right)
        .filter(|cost| *cost <= MAX_COST)
        .ok_or(RuntimeNetError::Limit)
}
