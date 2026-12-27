use buffa::{
    encoding::{Tag, WireType, skip_field},
    types::borrow_bytes,
};

/// The view decoder pushes one vector element per repeated or unknown field,
/// so this bounds its heap use regardless of frame size. Unmeasured against
/// live traffic: one publish entry costs 3 fields, one IHAVE id costs 1.
pub(crate) const MAX_RPC_FIELDS: u32 = 16 * 1024;

/// Field numbers of a message that hold nested messages.
struct Message(&'static [(u32, &'static Message)]);

const LEAF: Message = Message(&[]);
const PRUNE: Message = Message(&[(2, &LEAF)]);
const CONTROL: Message =
    Message(&[(1, &LEAF), (2, &LEAF), (3, &LEAF), (4, &PRUNE), (5, &LEAF), (6, &LEAF)]);
const RPC: Message = Message(&[(1, &LEAF), (2, &LEAF), (3, &CONTROL), (10, &LEAF)]);

impl Message {
    /// Malformed input ends the walk as `true`: the decoder reports it, after
    /// pushing at most `budget` elements.
    fn fits(&self, mut buf: &[u8], budget: &mut u32) -> bool {
        while !buf.is_empty() {
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            *budget = left;

            let Ok(tag) = Tag::decode(&mut buf) else {
                return true;
            };
            let nested = self.0.iter().find(|(number, _)| *number == tag.field_number());
            match nested {
                Some((_, message)) if tag.wire_type() == WireType::LengthDelimited => {
                    let Ok(body) = borrow_bytes(&mut buf) else {
                        return true;
                    };
                    if !message.fits(body, budget) {
                        return false;
                    }
                }
                _ => {
                    if skip_field(tag, &mut buf).is_err() {
                        return true;
                    }
                }
            }
        }
        true
    }
}

/// `None` for a frame of more than `limit` fields.
pub(crate) fn count_fields(rpc: &[u8], limit: u32) -> Option<u32> {
    let mut left = limit;
    RPC.fits(rpc, &mut left).then(|| limit - left)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use buffa::{Message as _, MessageView as _};

    use super::*;
    use crate::generated::{ControlIHave, ControlMessage, Message as Publish, RPC as Rpc, RPCView};

    #[test]
    fn empty_publish_entries_exceed_the_budget() {
        // Field 2, length 0.
        let frame = [0x12, 0x00].repeat(MAX_RPC_FIELDS as usize + 1);
        assert_eq!(count_fields(&frame, MAX_RPC_FIELDS), None);
        let fits = &frame[..2 * MAX_RPC_FIELDS as usize];
        assert_eq!(count_fields(fits, MAX_RPC_FIELDS), Some(MAX_RPC_FIELDS));
    }

    /// Holds `ids + 3` fields: control, ihave and topic_id precede the ids.
    fn ihave_frame(ids: usize) -> Vec<u8> {
        let ihave = ControlIHave {
            topic_id: Some("t".into()),
            message_ids: vec![vec![0; 20]; ids],
            ..Default::default()
        };
        let control = ControlMessage { ihave: vec![ihave], ..Default::default() };
        Rpc { control: control.into(), ..Default::default() }.encode_to_vec()
    }

    #[test]
    fn nested_fields_count_toward_the_budget() {
        let ids = MAX_RPC_FIELDS as usize - 3;
        assert_eq!(count_fields(&ihave_frame(ids), MAX_RPC_FIELDS), Some(MAX_RPC_FIELDS));
        assert_eq!(count_fields(&ihave_frame(ids + 1), MAX_RPC_FIELDS), None);
    }

    /// Every message of `gossipsub.proto`: its fields' numbers and types.
    type Schema = HashMap<&'static str, Vec<(u32, &'static str)>>;

    fn schema() -> Schema {
        let mut schema = Schema::new();
        let mut scopes = Vec::new();
        for line in include_str!("protobuf/gossipsub.proto").lines() {
            let code = line.split("//").next().unwrap();
            let words: Vec<_> =
                code.split([' ', '\t', '=', ';']).filter(|word| !word.is_empty()).collect();
            match words[..] {
                ["message", name, "{"] => {
                    assert!(schema.insert(name, Vec::new()).is_none(), "two messages {name}");
                    scopes.push(name);
                }
                ["enum", name, "{"] => scopes.push(name),
                ["}"] => _ = scopes.pop().unwrap(),
                ["optional" | "required" | "repeated", kind, _, number] => {
                    let message = scopes.last().unwrap();
                    schema.get_mut(message).unwrap().push((number.parse().unwrap(), kind));
                }
                _ => {}
            }
        }
        schema
    }

    fn assert_walks_nested_messages(walked: &Message, name: &str, schema: &Schema) {
        let nested: Vec<_> =
            schema[name].iter().filter(|(_, kind)| schema.contains_key(kind)).collect();
        assert!(
            walked.0.iter().map(|(number, _)| number).eq(nested.iter().map(|(number, _)| number)),
            "the walk of {name} must enter exactly the fields {nested:?}"
        );
        for ((_, message), (_, kind)) in walked.0.iter().zip(nested) {
            assert_walks_nested_messages(message, kind, schema);
        }
    }

    #[test]
    fn the_walk_enters_every_nested_message_of_the_schema() {
        assert_walks_nested_messages(&RPC, "RPC", &schema());
    }

    #[test]
    fn merged_controls_and_unknown_fields_are_counted() {
        let merged = [ihave_frame(10), ihave_frame(20)].concat();
        let view = RPCView::decode_view(&merged).unwrap();
        assert_eq!(view.control.as_option().unwrap().ihave.len(), 2);
        assert_eq!(count_fields(&merged, MAX_RPC_FIELDS), Some(36));

        // Field 15, varint 0: in the RPC, in a publish entry and in a control.
        let unknown = [0x78, 0x00];
        let in_publish = [&[0x12, 0x02], &unknown[..]].concat();
        let in_control = [&[0x1a, 0x02], &unknown[..]].concat();
        for (frame, fields) in [(&unknown[..], 1), (&in_publish, 2), (&in_control, 2)] {
            assert!(RPCView::decode_view(frame).is_ok());
            assert_eq!(count_fields(&frame.repeat(5), MAX_RPC_FIELDS), Some(5 * fields));
        }
    }

    #[test]
    fn publish_payload_is_skipped_not_walked() {
        let publish = Publish {
            data: Some([0x12, 0x00].repeat(MAX_RPC_FIELDS as usize)),
            topic: "t".into(),
            ..Default::default()
        };
        let frame = Rpc { publish: vec![publish], ..Default::default() }.encode_to_vec();
        assert_eq!(count_fields(&frame, MAX_RPC_FIELDS), Some(3));
    }
}
