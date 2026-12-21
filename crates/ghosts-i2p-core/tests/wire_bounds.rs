use ghosts_i2p_core::wire::{ByteCursor, TruncatedInput, WireError};

#[test]
fn checkpoints_restore_backward_and_forward_in_the_same_range() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x56]);
    let start = cursor.checkpoint();
    assert_eq!(cursor.read_u8(), Ok(0x12));
    let middle = cursor.checkpoint();
    assert_eq!(cursor.read_u16_be(), Ok(0x3456));
    let end = cursor.checkpoint();

    cursor.restore(start).unwrap();
    assert_eq!(cursor.position(), 0);
    cursor.restore(middle).unwrap();
    assert_eq!(cursor.read_u8(), Ok(0x34));
    cursor.restore(end).unwrap();
    assert!(cursor.finish().is_ok());
    assert_eq!(cursor.read_u8().unwrap_err().offset, 3);
}

#[test]
fn foreign_slice_checkpoints_are_rejected_without_mutation() {
    let input = [0x12, 0x34, 0x56];
    let other = [0x78, 0x9a, 0xbc];
    let mut cursor = ByteCursor::new(&input);
    cursor.read_u8().unwrap();
    let foreign = ByteCursor::new(&other).checkpoint();
    let different_length = ByteCursor::new(&input[..2]).checkpoint();
    let different_start = ByteCursor::new(&input[1..]).checkpoint();
    for checkpoint in [foreign, different_length, different_start] {
        assert_eq!(
            cursor.restore(checkpoint),
            Err(WireError::InvalidCheckpoint { offset: 1 })
        );
        assert_eq!((cursor.position(), cursor.remaining()), (1, 2));
    }
    assert_eq!(cursor.read_u16_be(), Ok(0x3456));
}

#[test]
fn checkpoints_are_range_scoped_not_unique_cursor_tokens() {
    let input = [0x12, 0x34];
    let mut first = ByteCursor::new(&input);
    first.read_u8().unwrap();
    let mut second = ByteCursor::new(&input);
    second.restore(first.checkpoint()).unwrap();
    assert_eq!(second.read_u8(), Ok(0x34));
    assert_eq!(first.position(), 1);
}

#[test]
fn a_child_cannot_read_into_the_parents_remaining_field() {
    let mut parent = ByteCursor::new(&[0xaa, 0x12, 0x34, 0xbb]);
    parent.read_u8().unwrap();
    let mut child = parent.subcursor(2).unwrap();
    assert_eq!((parent.position(), parent.remaining()), (3, 1));
    assert_eq!((child.position(), child.remaining()), (0, 2));
    assert_eq!(
        child.read_u32_be(),
        Err(TruncatedInput {
            offset: 0,
            needed: 4,
            remaining: 2
        })
    );
    assert_eq!(child.read_u16_be(), Ok(0x1234));
    assert!(child.finish().is_ok());
    assert_eq!(child.read_u8().unwrap_err().offset, 2);
    assert_eq!(parent.read_u8(), Ok(0xbb));
}

#[test]
fn child_creation_failure_and_empty_children_preserve_parent_position() {
    let mut parent = ByteCursor::new(&[0x12, 0x34]);
    parent.read_u8().unwrap();
    for length in [2, usize::MAX] {
        let error = parent.subcursor(length).unwrap_err();
        assert_eq!(
            error,
            TruncatedInput {
                offset: 1,
                needed: length,
                remaining: 1
            }
        );
        assert_eq!(parent.position(), 1);
    }
    assert!(parent.subcursor(0).unwrap().finish().is_ok());
    assert_eq!(parent.position(), 1);
    parent.read_u8().unwrap();
    assert!(parent.subcursor(0).unwrap().finish().is_ok());
    assert_eq!(parent.position(), 2);
}

#[test]
fn nested_children_have_local_offsets_and_independent_consumption() {
    let mut parent = ByteCursor::new(&[0xaa, 0xbb, 0x12, 0x34, 0xcc]);
    parent.read_u8().unwrap();
    let parent_checkpoint = parent.checkpoint();
    let mut child = parent.subcursor(3).unwrap();
    assert!(child.restore(parent_checkpoint).is_err());
    child.read_u8().unwrap();
    let mut grandchild = child.subcursor(2).unwrap();
    grandchild.read_u8().unwrap();
    assert_eq!(
        grandchild.read_u16_be().unwrap_err(),
        TruncatedInput {
            offset: 1,
            needed: 2,
            remaining: 1,
        }
    );
    assert!(child.finish().is_ok());
    assert_eq!(parent.read_u8(), Ok(0xcc));
}

#[test]
fn finish_reports_trailing_bytes_without_advancing() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34]);
    assert_eq!(
        cursor.finish(),
        Err(WireError::TrailingBytes {
            offset: 0,
            remaining: 2
        })
    );
    cursor.read_u8().unwrap();
    assert_eq!(
        cursor.finish(),
        Err(WireError::TrailingBytes {
            offset: 1,
            remaining: 1
        })
    );
    assert_eq!(cursor.position(), 1);
    cursor.read_u8().unwrap();
    assert_eq!(cursor.finish(), Ok(()));
}

#[test]
fn checkpoint_debug_has_no_input_contents() {
    let cursor = ByteCursor::new(b"sensitive-key");
    assert_eq!(
        format!("{:?}", cursor.checkpoint()),
        "Checkpoint { position: 0, length: 13, .. }"
    );
}
