//! D09 fixtures only; no production encoder/decoder is implemented here.
//!
//! Alphabet and compatibility cases reference PurpleI2P i2pd 2.61.0, commit
//! 95ef8d1692f9c95b12757ba9851d955ec6689755, libi2pd/Base.cpp and
//! tests/test-base-64.cpp. Copyright (c) 2013-2026, The PurpleI2P Project;
//! BSD-3-Clause terms are retained in THIRD_PARTY_LICENSES.md.
//!
//! Apart from the attributed "test"/empty/size compatibility cases, byte/string
//! pairs are hand-derived synthetic examples. See docs/M02_BASE64.md for the
//! derivation and the deliberate stricter decoding policy. Future codec tests
//! must exercise these literal vectors, not regenerate expected output.

pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";

pub struct ValidVector {
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub encoded: &'static str,
}

pub const VALID: &[ValidVector] = &[
    ValidVector {
        name: "empty",
        bytes: b"",
        encoded: "",
    },
    ValidVector {
        name: "one ASCII byte",
        bytes: b"f",
        encoded: "Zg==",
    },
    ValidVector {
        name: "two ASCII bytes",
        bytes: b"fo",
        encoded: "Zm8=",
    },
    ValidVector {
        name: "three ASCII bytes",
        bytes: b"foo",
        encoded: "Zm9v",
    },
    ValidVector {
        name: "four ASCII bytes",
        bytes: b"foob",
        encoded: "Zm9vYg==",
    },
    ValidVector {
        name: "five ASCII bytes",
        bytes: b"fooba",
        encoded: "Zm9vYmE=",
    },
    ValidVector {
        name: "six ASCII bytes",
        bytes: b"foobar",
        encoded: "Zm9vYmFy",
    },
    ValidVector {
        name: "baseline test",
        bytes: b"test",
        encoded: "dGVzdA==",
    },
    ValidVector {
        name: "one zero byte",
        bytes: &[0],
        encoded: "AA==",
    },
    ValidVector {
        name: "two zero bytes",
        bytes: &[0, 0],
        encoded: "AAA=",
    },
    ValidVector {
        name: "three zero bytes",
        bytes: &[0, 0, 0],
        encoded: "AAAA",
    },
    ValidVector {
        name: "binary counter",
        bytes: &[0, 1, 2],
        encoded: "AAEC",
    },
    ValidVector {
        name: "one high byte",
        bytes: &[0xff],
        encoded: "~w==",
    },
    ValidVector {
        name: "two high bytes",
        bytes: &[0xff, 0xff],
        encoded: "~~8=",
    },
    ValidVector {
        name: "three high bytes",
        bytes: &[0xff, 0xff, 0xff],
        encoded: "~~~~",
    },
    ValidVector {
        name: "index 62 padded",
        bytes: &[0xf8],
        encoded: "-A==",
    },
    ValidVector {
        name: "index 63 padded",
        bytes: &[0xfc],
        encoded: "~A==",
    },
    ValidVector {
        name: "both I2P substitutions",
        bytes: &[0xfb, 0xff, 0xff],
        encoded: "-~~~",
    },
    ValidVector {
        name: "mixed high bytes",
        bytes: &[0xfd, 0xfe, 0xff],
        encoded: "~f7~",
    },
    ValidVector {
        name: "every sextet index in order",
        bytes: &[
            0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14,
            0x93, 0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92,
            0x59, 0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7,
            0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf,
        ],
        encoded: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~",
    },
];

/// A fault category, not a promise about which error wins for inputs with more
/// than one defect. Actual decoder rejection is a D11 acceptance requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    Alphabet,
    Length,
    Padding,
    NonZeroTrailingBits,
}

pub struct RejectedVector {
    pub input: &'static [u8],
    pub reason: RejectReason,
}

pub const REJECTED: &[RejectedVector] = &[
    RejectedVector {
        input: b"+~~~",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"~///",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"____",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"dG/z.A==",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"Z g=",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"Zg==\n",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"Zg==\r\n",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"\tAAA",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"\0AAA",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"\xffAAA",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"AA\xc3\xa9",
        reason: RejectReason::Alphabet,
    },
    RejectedVector {
        input: b"A",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"Zg",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"Zg=",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"Zm8",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"dGVzdA=",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"AAAAA",
        reason: RejectReason::Length,
    },
    RejectedVector {
        input: b"=AAA",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"====",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"Z===",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"Zg=A",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"AA==AAAA",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"AA==AA==",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"AAAA====",
        reason: RejectReason::Padding,
    },
    RejectedVector {
        input: b"Zh==",
        reason: RejectReason::NonZeroTrailingBits,
    },
    RejectedVector {
        input: b"AB==",
        reason: RejectReason::NonZeroTrailingBits,
    },
    RejectedVector {
        input: b"Zm9=",
        reason: RejectReason::NonZeroTrailingBits,
    },
    RejectedVector {
        input: b"AAB=",
        reason: RejectReason::NonZeroTrailingBits,
    },
];

/// `None` denotes an encoded size unrepresentable by usize, not an allocation
/// request. Includes boundary arithmetic without constructing enormous buffers.
pub const ENCODED_SIZES: &[(usize, Option<usize>)] = &[
    (0, Some(0)),
    (1, Some(4)),
    (2, Some(4)),
    (3, Some(4)),
    (4, Some(8)),
    (5, Some(8)),
    (6, Some(8)),
    (7, Some(12)),
    (9, Some(12)),
    (10, Some(16)),
    (12, Some(16)),
    (13, Some(20)),
    ((usize::MAX / 4) * 3, Some((usize::MAX / 4) * 4)),
    ((usize::MAX / 4) * 3 + 1, None),
    (usize::MAX - 1, None),
    (usize::MAX, None),
];
