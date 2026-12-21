use ghosts_i2p_client::torrent::{Bencode, bencode_encode};
use ghosts_i2p_client::torrent_rpc::*;
use std::collections::BTreeMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn dict(items: Vec<(&[u8], Bencode)>) -> Bencode {
    Bencode::Dict(
        items
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v))
            .collect::<BTreeMap<_, _>>(),
    )
}
fn bytes(s: &[u8]) -> Bencode {
    Bencode::Bytes(s.to_vec())
}
fn make_torrent(data: &[u8], piece_len: u32) -> Vec<u8> {
    let mut pieces = Vec::new();
    for chunk in data.chunks(piece_len as usize) {
        pieces.extend_from_slice(&ghosts_i2p_crypto::symmetric::hash::sha1(chunk));
    }
    let info = dict(vec![
        (b"name", bytes(b"file.bin")),
        (b"piece length", Bencode::Int(i64::from(piece_len))),
        (b"pieces", bytes(&pieces)),
        (b"length", Bencode::Int(data.len() as i64)),
    ]);
    bencode_encode(&dict(vec![
        (b"announce", bytes(b"http://tracker.i2p:7070/announce")),
        (b"info", info),
    ]))
    .unwrap()
}

fn request(method: &str, arguments: &str, tag: i64) -> Vec<u8> {
    format!("{{\"method\":\"{method}\",\"arguments\":{arguments},\"tag\":{tag}}}").into_bytes()
}

#[test]
fn base64_standard_codec_is_rfc4648_and_bounded() {
    assert_eq!(base64_standard_encode(b""), "");
    assert_eq!(base64_standard_encode(b"f"), "Zg==");
    assert_eq!(base64_standard_encode(b"fo"), "Zm8=");
    assert_eq!(base64_standard_encode(b"foo"), "Zm9v");
    assert_eq!(base64_standard_encode(&[0xfb, 0xff]), "+/8=");
    for input in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foobar",
        &[0xfb, 0xff, 0x00],
    ] {
        let encoded = base64_standard_encode(input);
        assert_eq!(base64_standard_decode(&encoded, 64).unwrap(), input);
    }
    assert_eq!(base64_standard_decode("Zg==", 64).unwrap(), b"f");
    assert_eq!(base64_standard_decode("+/8=", 64).unwrap(), [0xfb, 0xff]);
    assert_eq!(
        base64_standard_decode("Zg==", 0).err(),
        Some(RpcError::Limit)
    );
    for bad in ["Zg=", "Zg===", "Z===", "Zh==", "Zg==A", "!!!!", "Zm9v\n"] {
        assert_eq!(
            base64_standard_decode(bad, 64).err(),
            Some(RpcError::InvalidBase64),
            "accepted {bad:?}"
        );
    }
}

#[test]
fn rpc_add_get_fields_table_and_lifecycle() -> TestResult {
    let data = vec![0x5au8; 50_000];
    let torrent = make_torrent(&data, 16 * 1024);
    let encoded = base64_standard_encode(&torrent);
    let mut handler = TorrentRpcHandler::new("/var/lib/ghosts-i2p/torrents", true);
    assert!(handler.add_tracker("http://tracker.i2p/announce"));
    assert!(!handler.add_tracker("http://tracker.i2p/announce"));
    assert!(!handler.add_tracker("not-a-tracker"));

    let response = handler.handle_request(&request(
        "torrent-add",
        &format!("{{\"metainfo\":\"{encoded}\"}}"),
        7,
    ));
    assert!(response.contains("\"tag\":7"), "{response}");
    assert!(response.contains("\"result\":\"success\""), "{response}");
    assert!(response.contains("\"torrent-added\""), "{response}");
    assert!(response.contains("\"id\":1"), "{response}");
    assert!(response.contains("\"name\":\"file.bin\""), "{response}");
    assert!(response.contains("\"hashString\":\""), "{response}");
    assert_eq!(handler.registry().count(), 1);

    let duplicate = handler.handle_request(&request(
        "torrent-add",
        &format!("{{\"metainfo\":\"{encoded}\"}}"),
        8,
    ));
    assert!(duplicate.contains("\"torrent-duplicate\""), "{duplicate}");
    assert!(duplicate.contains("\"id\":1"), "{duplicate}");

    let fields = "\"fields\":[\"name\",\"status\",\"isFinished\",\"sizeWhenDone\",\"leftUntilDone\",\"rateDownload\",\"rateUpload\",\"peersGettingFromUs\",\"peersSendingToUs\",\"pieceCount\",\"pieceSize\",\"totalSize\",\"percentDone\",\"hashString\",\"magnetLink\",\"pieces\",\"piecesAvailable\",\"wanted\",\"priorities\",\"error\",\"errorString\",\"eta\",\"uploadRatio\",\"metadataPercentComplete\",\"haveValid\",\"uploadedEver\",\"downloadedEver\",\"isStalled\",\"labels\",\"queuePosition\",\"recheckProgress\",\"seedRatioMode\",\"seedRatioLimit\",\"downloadDir\",\"webseedsSendingToUs\",\"peersConnected\",\"peers\",\"files\",\"fileStats\",\"trackers\",\"trackerStats\",\"comment\",\"creator\"]";
    let got = handler.handle_request(&request(
        "torrent-get",
        &format!("{{\"ids\":[1],{fields}}}"),
        0,
    ));
    assert!(got.contains("\"result\":\"success\""), "{got}");
    assert!(got.contains("\"name\":\"file.bin\""), "{got}");
    assert!(got.contains("\"status\":4"), "{got}");
    assert!(got.contains("\"isFinished\":false"), "{got}");
    assert!(got.contains("\"sizeWhenDone\":50000"), "{got}");
    assert!(got.contains("\"leftUntilDone\":50000"), "{got}");
    assert!(got.contains("\"pieceCount\":4"), "{got}");
    assert!(got.contains("\"pieceSize\":16384"), "{got}");
    assert!(got.contains("\"percentDone\":0"), "{got}");
    assert!(
        got.contains("\"magnetLink\":\"magnet:?xt=urn:btih:"),
        "{got}"
    );
    assert!(got.contains("\"pieces\":\"AA==\""), "{got}");
    assert!(got.contains("\"piecesAvailable\":\"AA==\""), "{got}");
    assert!(got.contains("\"wanted\":[1]"), "{got}");
    assert!(got.contains("\"priorities\":[0]"), "{got}");
    assert!(got.contains("\"eta\":-2"), "{got}");
    assert!(got.contains("\"uploadRatio\":1"), "{got}");
    assert!(got.contains("\"metadataPercentComplete\":1"), "{got}");
    assert!(
        got.contains("\"files\":[{\"bytesCompleted\":0,\"length\":50000,\"name\":\"file.bin\"}]"),
        "{got}"
    );
    assert!(
        got.contains(
            "\"trackers\":[{\"announce\":\"http://tracker.i2p/announce\",\"id\":0,\"tier\":0}]"
        ),
        "{got}"
    );
    assert!(
        got.contains("\"trackerStats\":[{\"announce\":\"http://tracker.i2p/announce\""),
        "{got}"
    );
    assert!(got.contains("\"host\":\"tracker.i2p\""), "{got}");
    assert!(got.contains("\"comment\":\"\""), "{got}");
    assert!(got.contains("\"creator\":\"\""), "{got}");

    let table = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":[1],\"fields\":[\"name\",\"status\"],\"format\":\"table\"}",
        0,
    ));
    assert!(
        table.contains("[[\"id\",\"name\",\"status\"],[1,\"file.bin\",4]]"),
        "{table}"
    );
    let empty_table = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":[999],\"fields\":[\"name\"],\"format\":\"table\"}",
        0,
    ));
    assert!(
        empty_table.contains("\"torrents\":[[\"name\"]]"),
        "{empty_table}"
    );

    // Mark complete and verify response fields/status transitions.
    let before = handler.registry().get(1).expect("torrent state");
    assert_eq!(before.meta.pieces.len(), 4);
    handler.registry_mut().get_mut(1).unwrap().complete();
    let complete = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":1,\"fields\":[\"status\",\"isFinished\",\"percentDone\",\"pieces\",\"haveValid\",\"leftUntilDone\",\"uploadRatio\",\"files\"]}",
        0,
    ));
    assert!(complete.contains("\"status\":6"), "{complete}");
    assert!(complete.contains("\"isFinished\":true"), "{complete}");
    assert!(complete.contains("\"percentDone\":1"), "{complete}");
    assert!(complete.contains("\"pieces\":\"8A==\""), "{complete}");
    assert!(complete.contains("\"haveValid\":50000"), "{complete}");
    assert!(complete.contains("\"leftUntilDone\":0"), "{complete}");
    assert!(complete.contains("\"bytesCompleted\":50000"), "{complete}");

    let stop = handler.handle_request(&request("torrent-stop", "{\"ids\":[1]}", 0));
    assert!(stop.contains("\"result\":\"success\""), "{stop}");
    let stopped = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":1,\"fields\":[\"status\"]}",
        0,
    ));
    assert!(stopped.contains("\"status\":0"), "{stopped}");
    let start = handler.handle_request(&request("torrent-start", "{}", 0));
    assert!(start.contains("\"result\":\"success\""), "{start}");
    let started = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":1,\"fields\":[\"status\"]}",
        0,
    ));
    assert!(started.contains("\"status\":6"), "{started}");

    let verify = handler.handle_request(&request("torrent-verify", "{\"ids\":[1]}", 0));
    assert!(verify.contains("\"result\":\"success\""), "{verify}");
    let verifying = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":1,\"fields\":[\"status\"]}",
        0,
    ));
    assert!(verifying.contains("\"status\":2"), "{verifying}");

    let session = handler.handle_request(&request("session-get", "{}", 0));
    assert!(session.contains("\"rpc-version\":17"), "{session}");
    assert!(
        session.contains("\"rpc-version-semver\":\"5.3.0\""),
        "{session}"
    );
    assert!(
        session.contains("\"download-dir\":\"/var/lib/ghosts-i2p/torrents\""),
        "{session}"
    );
    assert!(session.contains("\"dht-enabled\":true"), "{session}");
    assert!(
        session.contains("\"memory-units\":[\"KiB\",\"MiB\",\"GiB\",\"TiB\"]"),
        "{session}"
    );

    let set = handler.handle_request(&request("session-set", "{\"dht-enabled\":false}", 0));
    assert!(set.contains("\"result\":\"success\""), "{set}");
    assert!(!handler.dht_enabled());
    let dht_off = handler.handle_request(&request("dht-stats", "{}", 0));
    assert!(dht_off.contains("\"supported\":false"), "{dht_off}");
    assert!(!dht_off.contains("numNodes"), "{dht_off}");
    handler.handle_request(&request("session-set", "{\"dht-enabled\":true}", 0));
    let dht_on =
        handler.handle_request(&request("dht-stats", "{\"fields\":[\"torrentHashes\"]}", 0));
    assert!(dht_on.contains("\"supported\":true"), "{dht_on}");
    assert!(dht_on.contains("\"numTorrents\":1"), "{dht_on}");
    assert!(dht_on.contains("\"torrentHashes\":[\""), "{dht_on}");

    let stats = handler.handle_request(&request("session-stats", "{}", 0));
    assert!(stats.contains("\"torrentCount\":1"), "{stats}");
    assert!(stats.contains("\"activeTorrentCount\":1"), "{stats}");
    assert!(stats.contains("\"pausedTorrentCount\":0"), "{stats}");
    assert!(stats.contains("\"downloadedBytes\":50000"), "{stats}");
    assert!(stats.contains("\"sessionCount\":1"), "{stats}");

    let set_tracker = handler.handle_request(&request(
        "torrent-set",
        "{\"trackerAdd\":[\"udp://udp-tracker.i2p:6969/announce\",\"bad\"]}",
        0,
    ));
    assert!(set_tracker.contains("\"success\""), "{set_tracker}");
    assert_eq!(handler.trackers().len(), 2);
    let reannounce = handler.handle_request(&request("torrent-reannounce", "{}", 0));
    assert!(reannounce.contains("\"success\""), "{reannounce}");

    let removed = handler.handle_request(&request("torrent-remove", "{\"ids\":[1]}", 0));
    assert!(removed.contains("\"success\""), "{removed}");
    assert_eq!(handler.registry().count(), 0);
    Ok(())
}

#[test]
fn rpc_magnet_pending_errors_and_bounds() {
    let mut handler = TorrentRpcHandler::new("/torrents", true);
    let hash = "0102030405060708090a0b0c0d0e0f1011121314";
    let added = handler.handle_request(&request(
        "torrent-add",
        &format!(
            "{{\"filename\":\"magnet:?xt=urn:btih:{hash}&dn=My%20File&tr=http%3A%2F%2Ftracker.i2p%2Fannounce\"}}"
        ),
        2,
    ));
    assert!(added.contains("\"torrent-added\""), "{added}");
    assert!(added.contains("\"name\":\"My File\""), "{added}");
    let hex_add = handler.handle_request(&request(
        "torrent-add",
        &format!("{{\"filename\":\"{hash}\"}}"),
        3,
    ));
    assert!(hex_add.contains("\"torrent-duplicate\""), "{hex_add}");
    assert!(handler.registry().get_pending(1).is_some());
    let got = handler.handle_request(&request(
        "torrent-get",
        "{\"ids\":[1],\"fields\":[\"name\",\"hashString\",\"metadataPercentComplete\",\"magnetLink\",\"status\",\"pieces\"]}",
        0,
    ));
    assert!(got.contains("\"name\":\"My File\""), "{got}");
    assert!(got.contains("\"metadataPercentComplete\":0"), "{got}");
    assert!(got.contains("\"status\":4"), "{got}");
    assert!(got.contains("\"pieces\":\"\""), "{got}");
    assert!(got.contains(&format!("\"hashString\":\"{hash}\"")), "{got}");

    // Stop/start/remove on pending entries and duplicate pending with same ID.
    let stop = handler.handle_request(&request("torrent-stop", "{\"ids\":[1]}", 0));
    assert!(stop.contains("\"success\""), "{stop}");
    let start = handler.handle_request(&request("torrent-start", "{\"ids\":[1]}", 0));
    assert!(start.contains("\"success\""), "{start}");
    let remove_all = handler.handle_request(&request("torrent-remove", "{}", 0));
    assert!(remove_all.contains("\"success\""), "{remove_all}");
    assert_eq!(handler.registry().count(), 0);

    for bad in [
        &b"not json"[..],
        b"[]",
        b"{\"method\":1}",
        b"{\"method\":\"unknown\"}",
        b"{\"method\":\"torrent-add\",\"arguments\":{}}",
        b"{\"method\":\"torrent-add\",\"arguments\":{\"metainfo\":\"AAAA\"}}",
        b"{\"method\":\"torrent-add\",\"arguments\":{\"metainfo\":\"bad\"}}",
        b"{\"method\":\"torrent-add\",\"arguments\":{\"filename\":\"magnet:?xt=urn:btih:short\"}}",
        b"{\"method\":\"torrent-get\",\"arguments\":{\"fields\":\"name\"}}",
        b"{\"method\":\"session-set\",\"arguments\":{\"dht-enabled\":\"no\"}}",
        b"{\"a\":1,\"a\":2,\"method\":\"session-get\"}",
    ] {
        let response = handler.handle_request(bad);
        assert!(
            response.contains("\"result\":\"Parse error\"")
                || response.contains("\"result\":\"Method not found\"")
                || response.contains("\"result\":\"invalid or corrupt torrent file\""),
            "unexpected response for {:?}: {response}",
            String::from_utf8_lossy(bad)
        );
    }
    let unknown =
        handler.handle_request(b"{\"method\":\"torrent-\\u0061dd\",\"arguments\":{},\"tag\":4}");
    assert!(
        unknown.contains("\"result\":\"invalid or corrupt torrent file\""),
        "{unknown}"
    );
    assert!(unknown.contains("\"tag\":4"), "{unknown}");
    let deep = "[".repeat(20);
    let response = handler.handle_request(
        format!("{{\"method\":\"session-get\",\"arguments\":{{\"x\":{deep}}}}}").as_bytes(),
    );
    assert!(response.contains("\"Parse error\""), "{response}");
    let large = vec![b' '; MAX_RPC_REQUEST + 1];
    assert!(handler.handle_request(&large).contains("\"Parse error\""));
}
