// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Every room key of a backup version, as the homeserver sends it, read an
//! entry at a time: the body is kept as bytes and each entry is parsed only
//! when its turn comes, so that a large backup is never parsed in one go.

/// `GET /_matrix/client/*/room_keys/keys` as ruma has it, with the body of
/// the answer kept as it came.
pub(super) mod whole_backup {
    use ruma::{
        api::{
            EmptyBody, IncomingResponse, Metadata, OutgoingRequest,
            auth_scheme::AccessToken,
            error::{DeserializationError, Error as ClientError, IntoHttpError},
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
    };

    metadata! {
        @for Request,
        method: GET,
        rate_limited: true,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/unstable/room_keys/keys",
            1.0 => "/_matrix/client/r0/room_keys/keys",
            1.1 => "/_matrix/client/v3/room_keys/keys",
        }
    }

    /// Every room key of the backup `version`.
    #[derive(Clone, Debug)]
    pub struct Request {
        pub version: String,
    }

    /// The body of the answer, unparsed.
    #[derive(Debug)]
    pub struct Response {
        pub body: Vec<u8>,
    }

    impl OutgoingRequest for Request {
        type Body = EmptyBody;
        type EndpointError = ClientError;
        type IncomingResponse = Response;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("version", &self.version)
                .finish();
            let url = Self::make_endpoint_url(path_builder_input, base_url, &[], &query)?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(EmptyBody)?)
        }
    }

    impl IncomingResponse for Response {
        type EndpointError = ClientError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(Self { body: response.body().to_vec() })
        }
    }
}

/// One entry of the body: a room key of a room, unparsed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Entry<'a> {
    pub room_id: String,
    pub session_id: String,
    pub data: &'a [u8],
}

/// Changed for Dirac: the homeserver's list of a backup's room keys is not
/// the JSON object the endpoint sends, from the byte given on.
#[derive(Debug, thiserror::Error)]
#[error("the backup's room keys are not well formed at byte {0}")]
pub struct Malformed(pub usize);

/// Where the reading of the body is.
enum Place {
    Start,
    Top,
    Rooms,
    Room(String),
    Sessions(String),
    Done,
}

/// The entries of a body, read one at a time. A value of a field the
/// endpoint does not have is skipped.
pub(super) struct Entries<'a> {
    body: &'a [u8],
    at: usize,
    place: Place,
}

impl<'a> Entries<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Self { body, at: 0, place: Place::Start }
    }

    /// The next entry, `None` once the body is read to its end.
    pub fn next_entry(&mut self) -> Result<Option<Entry<'a>>, Malformed> {
        loop {
            match std::mem::replace(&mut self.place, Place::Done) {
                Place::Start => {
                    self.expect(b'{')?;
                    self.place = Place::Top;
                }
                Place::Top => match self.member()? {
                    None => {
                        self.space();
                        if self.at != self.body.len() {
                            return Err(Malformed(self.at));
                        }
                        return Ok(None);
                    }
                    Some(key) if key == "rooms" && self.peek() == Some(b'{') => {
                        self.at += 1;
                        self.place = Place::Rooms;
                    }
                    Some(_) => {
                        self.skip_value()?;
                        self.place = Place::Top;
                    }
                },
                Place::Rooms => match self.member()? {
                    None => self.place = Place::Top,
                    Some(room_id) if self.peek() == Some(b'{') => {
                        self.at += 1;
                        self.place = Place::Room(room_id);
                    }
                    Some(_) => {
                        self.skip_value()?;
                        self.place = Place::Rooms;
                    }
                },
                Place::Room(room_id) => match self.member()? {
                    None => self.place = Place::Rooms,
                    Some(key) if key == "sessions" && self.peek() == Some(b'{') => {
                        self.at += 1;
                        self.place = Place::Sessions(room_id);
                    }
                    Some(_) => {
                        self.skip_value()?;
                        self.place = Place::Room(room_id);
                    }
                },
                Place::Sessions(room_id) => match self.member()? {
                    None => self.place = Place::Room(room_id),
                    Some(session_id) => {
                        let start = self.at;
                        self.skip_value()?;
                        let entry = Entry {
                            room_id: room_id.clone(),
                            session_id,
                            data: &self.body[start..self.at],
                        };
                        self.place = Place::Sessions(room_id);
                        return Ok(Some(entry));
                    }
                },
                Place::Done => return Ok(None),
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.body.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), Malformed> {
        self.space();
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(Malformed(self.at))
        }
    }

    /// The key of the next member of the object being read, with the reader
    /// at its value; `None`, past the closing brace, when there is none.
    fn member(&mut self) -> Result<Option<String>, Malformed> {
        self.space();
        match self.peek() {
            Some(b'}') => {
                self.at += 1;
                return Ok(None);
            }
            Some(b',') => {
                self.at += 1;
                self.space();
            }
            _ => {}
        }
        let start = self.at;
        if self.peek() != Some(b'"') {
            return Err(Malformed(self.at));
        }
        self.skip_string()?;
        let key = matrix_sdk_common::serde_helpers::from_json_slice(&self.body[start..self.at])
            .map_err(|_| Malformed(start))?;
        self.expect(b':')?;
        self.space();
        Ok(Some(key))
    }

    /// Past the string that starts at the reader.
    fn skip_string(&mut self) -> Result<(), Malformed> {
        let start = self.at;
        self.at += 1;
        loop {
            match self.peek() {
                None => return Err(Malformed(start)),
                Some(b'\\') => self.at += 2,
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(_) => self.at += 1,
            }
        }
    }

    /// Past the value that starts at the reader.
    fn skip_value(&mut self) -> Result<(), Malformed> {
        let start = self.at;
        match self.peek() {
            None => Err(Malformed(start)),
            Some(b'"') => self.skip_string(),
            Some(b'{' | b'[') => {
                let mut depth = 0usize;
                loop {
                    match self.peek() {
                        None => return Err(Malformed(start)),
                        Some(b'"') => self.skip_string()?,
                        Some(b'{' | b'[') => {
                            depth += 1;
                            self.at += 1;
                        }
                        Some(b'}' | b']') => {
                            depth -= 1;
                            self.at += 1;
                            if depth == 0 {
                                return Ok(());
                            }
                        }
                        Some(_) => self.at += 1,
                    }
                }
            }
            Some(_) => {
                while !matches!(
                    self.peek(),
                    None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                ) {
                    self.at += 1;
                }
                if self.at == start { Err(Malformed(start)) } else { Ok(()) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Entries, Entry};

    fn all(body: &str) -> Result<Vec<(String, String, String)>, usize> {
        let mut entries = Entries::new(body.as_bytes());
        let mut found = Vec::new();
        loop {
            match entries.next_entry() {
                Ok(Some(Entry { room_id, session_id, data })) => {
                    found.push((room_id, session_id, String::from_utf8(data.to_vec()).unwrap()))
                }
                Ok(None) => return Ok(found),
                Err(error) => return Err(error.0),
            }
        }
    }

    fn entry(room: &str, session: &str, data: &str) -> (String, String, String) {
        (room.to_owned(), session.to_owned(), data.to_owned())
    }

    #[test]
    fn every_entry_is_read_in_order_with_its_room() {
        let body = r#" { "rooms" : {
            "!a:x": { "sessions": { "s1": {"n": 1, "t": "}{\"]"}, "s\"2": [1, {"x": "y"}] } },
            "!b:x": { "other": {"sessions": {"no": 1}}, "sessions": { "s3": 3, "s4": "four" } }
        }, "next": null } "#;
        assert_eq!(
            all(body),
            Ok(vec![
                entry("!a:x", "s1", r#"{"n": 1, "t": "}{\"]"}"#),
                entry("!a:x", "s\"2", r#"[1, {"x": "y"}]"#),
                entry("!b:x", "s3", "3"),
                entry("!b:x", "s4", r#""four""#),
            ])
        );
    }

    #[test]
    fn empty_bodies_have_no_entries() {
        assert_eq!(all(r#"{"rooms": {}}"#), Ok(vec![]));
        assert_eq!(all(r#"{}"#), Ok(vec![]));
        assert_eq!(all(r#"{"rooms": {"!a:x": {}}}"#), Ok(vec![]));
        assert_eq!(all(r#"{"rooms": {"!a:x": {"sessions": {}}}}"#), Ok(vec![]));
        // Fields that are not objects where objects belong are skipped.
        assert_eq!(all(r#"{"rooms": {"!a:x": 7, "!b:x": {"sessions": "no"}}}"#), Ok(vec![]));
    }

    #[test]
    fn a_cut_body_is_malformed_after_the_entries_it_holds() {
        let body = r#"{"rooms": {"!a:x": {"sessions": {"s1": {"n": 1}, "s2": {"n": "#;
        let mut entries = Entries::new(body.as_bytes());
        assert_eq!(entries.next_entry().unwrap().unwrap().session_id, "s1");
        assert!(entries.next_entry().is_err());
        assert!(all(r#"[1, 2]"#).is_err());
        assert!(all(r#"{"rooms": {"!a:x": {"sessions": {"s1": 1}}}} trailing"#).is_err());
    }
}
