use super::*;

impl WebSocketBinaryFrameDecoder {
    pub fn push(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.extend(input)?;
        let mut messages = Vec::new();
        while let Some(message) = self.next_message()? {
            messages.push(message.to_vec());
        }
        Ok(messages)
    }
}
