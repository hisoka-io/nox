//! Single-thread cost of building packets and processing the first hop, as CSV in microseconds.
//! Unlike the criterion benches it uses production proof of work and format 2 replies.
use nox_crypto::sphinx::{build_multi_hop_packet, into_result, surb::Surb};
use nox_crypto::{PathHop, ProcessResult, SphinxHeader};
use std::{error::Error, hint::black_box, time::Instant};
use x25519_dalek::{PublicKey, StaticSecret};

const POW_BITS: u32 = 3;
const CALLS_PER_SAMPLE: usize = 64;
const SAMPLES: usize = 21;

fn measure(name: &str, mut operation: impl FnMut()) {
    let mut sample = || {
        let start = Instant::now();
        for _ in 0..CALLS_PER_SAMPLE {
            operation();
        }
        start.elapsed().as_secs_f64() * 1e6 / CALLS_PER_SAMPLE as f64
    };
    sample();
    let mut times: Vec<f64> = (0..SAMPLES).map(|_| sample()).collect();
    times.sort_by(f64::total_cmp);
    let (low, median, high) = (times[2], times[SAMPLES / 2], times[SAMPLES - 3]);
    println!("{name},{low:.1},{median:.1},{high:.1}");
}

fn main() -> Result<(), Box<dyn Error>> {
    let keys = [7u8, 8, 9].map(|seed| StaticSecret::from([seed; 32]));
    let path: Vec<PathHop> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| PathHop {
            public_key: PublicKey::from(key),
            address: format!("/ip4/127.0.0.1/tcp/{}", 9000 + i),
        })
        .collect();

    let payload = [0x42; 1024];
    let packet = build_multi_hop_packet(&path, &payload, POW_BITS)?;
    let (header, body) = SphinxHeader::from_bytes(&packet)?;
    let reply = Surb::new_v2(&path, POW_BITS)?.0.encapsulate_v2(&payload)?;
    let (reply_header, reply_body) = SphinxHeader::from_bytes(reply.as_bytes())?;
    for (header, body) in [(&header, body), (&reply_header, reply_body)] {
        let result = into_result(header.process(&keys[0], body.to_vec())?);
        assert!(matches!(result, ProcessResult::Forward { .. }));
    }

    println!("operation,p10_us,median_us,p90_us");
    measure("build_forward_packet", || {
        black_box(build_multi_hop_packet(black_box(&path), &payload, POW_BITS).is_ok());
    });
    measure("process_forward_hop", || {
        black_box(header.process(black_box(&keys[0]), body.to_vec()).is_ok());
    });
    measure("build_reply_block", || {
        black_box(Surb::new_v2(black_box(&path), POW_BITS).is_ok());
    });
    measure("process_reply_hop", || {
        black_box(
            reply_header
                .process(black_box(&keys[0]), reply_body.to_vec())
                .is_ok(),
        );
    });
    measure("verify_header", || {
        black_box(header.verify(black_box(&keys[0])).is_ok());
    });
    Ok(())
}
