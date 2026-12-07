//! Sorted UTF-8 JSON, bounded while encoding, without altering string contents.
use std::io::{self, Write};

use serde_json::Value;

use crate::{Error, Result};

struct Bounded {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("bounded context JSON"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn canonical(value: &Value, maximum: usize) -> Result<Vec<u8>> {
    fn visit(value: &Value, depth: usize, output: &mut Bounded) -> Result<()> {
        if depth > 128 {
            return Err(Error::BoundExceeded("JSON nesting"));
        }
        let fail = |_| Error::BoundExceeded("encoded JSON bytes");
        match value {
            Value::Object(values) => {
                output.write_all(b"{").map_err(fail)?;
                let mut keys: Vec<_> = values.keys().collect();
                keys.sort_unstable();
                for (index, key) in keys.into_iter().enumerate() {
                    if index != 0 {
                        output.write_all(b",").map_err(fail)?;
                    }
                    serde_json::to_writer(&mut *output, key)
                        .map_err(|_| Error::BoundExceeded("encoded JSON bytes"))?;
                    output.write_all(b":").map_err(fail)?;
                    visit(&values[key], depth + 1, output)?;
                }
                output.write_all(b"}").map_err(fail)?;
            }
            Value::Array(values) => {
                output.write_all(b"[").map_err(fail)?;
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        output.write_all(b",").map_err(fail)?;
                    }
                    visit(value, depth + 1, output)?;
                }
                output.write_all(b"]").map_err(fail)?;
            }
            _ => serde_json::to_writer(&mut *output, value)
                .map_err(|_| Error::BoundExceeded("encoded JSON bytes"))?,
        }
        Ok(())
    }
    let mut output = Bounded {
        bytes: Vec::new(),
        maximum,
    };
    visit(value, 0, &mut output)?;
    Ok(output.bytes)
}
