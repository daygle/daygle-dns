//! Minimal answers to `ANY` queries over UDP (RFC 8482).
//!
//! An `ANY` query asks for every record at a name, so its answer can be many
//! times the size of the query: a favourite of reflection attacks, which
//! send it over UDP from a forged source address. RFC 8482 lets a server
//! answer with a subset instead (section 4.1). Here an `ANY` response going
//! out over UDP keeps one RRset of the query name (with the signatures
//! covering it, so a signed answer still validates) and drops the rest,
//! along with the additional section that served them. The authority
//! section is kept: a negative answer's SOA and proofs are unchanged.
//!
//! Hickory's zone store already answers `ANY` for a hosted zone with one
//! RRset. This layer covers every other source of an answer: recursive and
//! forwarded lookups (an upstream may send everything), split-horizon
//! names and RPZ local data.
//!
//! TCP, DoT, DoH and DoQ answers are left whole: the client's address is
//! proven there, so it cannot be a reflection victim, and `dig +tcp ANY`
//! keeps working for troubleshooting. A TSIG-signed request is left alone
//! too, as rewriting the response would break its signature.

use hickory_proto::op::{Message, Metadata};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecoder, BinEncoder};
use hickory_server::net::NetError;
use hickory_server::server::{Request, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::{MessageResponse, MessageResponseBuilder, Queries};

/// The query to minimize the response of: its name and the question
/// section as received, to rebuild the response with.
#[derive(Clone)]
struct AnyQuery {
    name: Name,
    queries: Box<[u8]>,
    query_count: usize,
}

/// Wraps a response handler, sending minimal `ANY` responses over UDP.
#[derive(Clone)]
pub struct MinimalAnyResponder<R> {
    inner: R,
    query: Option<AnyQuery>,
}

impl<R> MinimalAnyResponder<R> {
    /// Minimize the response to `request` when `enabled`, the request is a
    /// UDP `ANY` query and it carries no TSIG signature.
    pub fn new(inner: R, request: &Request, enabled: bool) -> Self {
        let udp = request.protocol() == hickory_server::net::xfer::Protocol::Udp;
        let query = (enabled && udp && request.signature.is_none())
            .then(|| {
                let query = request.queries.queries().first()?;
                (query.query_type() == RecordType::ANY).then(|| AnyQuery {
                    name: Name::from(query.name().clone()),
                    queries: request.queries.as_bytes().into(),
                    query_count: request.queries.len(),
                })
            })
            .flatten();
        Self { inner, query }
    }
}

/// The answer records an `ANY` response keeps (RFC 8482 section 4.1): the
/// first RRset owned by `qname`, and the RRSIGs covering it. `None` when
/// there is nothing to drop, so the response can go out unchanged.
pub fn minimal_answers(qname: &Name, answers: &[Record]) -> Option<Vec<Record>> {
    let kept = answers
        .iter()
        // `Name` equality ignores case.
        .find(|r| r.record_type() != RecordType::RRSIG && r.name == *qname)?
        .record_type();
    let keep = |r: &Record| {
        r.name == *qname
            && match &r.data {
                RData::DNSSEC(dnssec) => match dnssec {
                    hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(sig) => {
                        sig.input().type_covered == kept
                    }
                    _ => r.record_type() == kept,
                },
                _ => r.record_type() == kept,
            }
    };
    if answers.iter().all(keep) {
        return None;
    }
    Some(answers.iter().filter(|r| keep(r)).cloned().collect())
}

#[async_trait::async_trait]
impl<R: ResponseHandler> ResponseHandler for MinimalAnyResponder<R> {
    async fn send_response<'a>(
        &mut self,
        response: MessageResponse<
            '_,
            'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
        >,
    ) -> Result<ResponseInfo, NetError> {
        let Some(query) = &self.query else {
            return self.inner.send_response(response).await;
        };
        let mut decoder = BinDecoder::new(&query.queries);
        let Ok(queries) = Queries::read(&mut decoder, query.query_count) else {
            return self.inner.send_response(response).await;
        };
        // The response's records are only reachable by encoding it: read it
        // back, and rebuild it with the records kept.
        let edns = response.edns();
        let mut metadata: Metadata = *response.metadata();
        let mut bytes = Vec::with_capacity(512);
        let decoded = {
            let mut encoder = BinEncoder::new(&mut bytes);
            encoder.set_max_size(u16::MAX);
            response
                .destructive_emit(&mut encoder)
                .ok()
                .and_then(|_| Message::from_vec(&bytes).ok())
        };
        let Some(message) = decoded else {
            // Cannot happen for a response this server built. Send it
            // truncated, so the client asks again over TCP, where the whole
            // answer is sent.
            metadata.truncation = true;
            let truncated = MessageResponseBuilder::new(&queries, edns).build_no_records(metadata);
            return self.inner.send_response(truncated).await;
        };
        let answers = minimal_answers(&query.name, &message.answers);
        let (answers, additionals): (&[Record], &[Record]) = match &answers {
            Some(kept) => (kept, &[]),
            None => (&message.answers, &message.additionals),
        };
        // The additional section read back holds no OPT record (that is the
        // message's EDNS), so `edns` puts the response's own back.
        let rebuilt = MessageResponseBuilder::new(&queries, edns).build(
            metadata,
            answers.iter(),
            message.authorities.iter(),
            std::iter::empty(),
            additionals.iter(),
        );
        self.inner.send_response(rebuilt).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn a(owner: &str) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        )
    }

    fn mx(owner: &str) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::MX(hickory_proto::rr::rdata::MX::new(10, name("mail.example."))),
        )
    }

    fn txt(owner: &str) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::NS(hickory_proto::rr::rdata::NS(name("ns1.example."))),
        )
    }

    #[test]
    fn keeps_the_first_rrset_of_the_query_name() {
        let qname = name("example.");
        let answers = vec![
            a("example."),
            a("example."),
            mx("example."),
            txt("example."),
        ];
        let kept = minimal_answers(&qname, &answers).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|r| r.record_type() == RecordType::A));
    }

    #[test]
    fn a_single_rrset_goes_out_unchanged() {
        let qname = name("example.");
        assert!(minimal_answers(&qname, &[a("example."), a("example.")]).is_none());
        assert!(minimal_answers(&qname, &[]).is_none());
    }

    #[test]
    fn owner_names_match_without_regard_to_case() {
        let qname = name("Example.");
        let kept = minimal_answers(&qname, &[mx("example."), txt("example.")]).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].record_type(), RecordType::MX);
    }
}
