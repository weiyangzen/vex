// SPDX-License-Identifier: Apache-2.0
//! Bundled 9-domain W3C/WHATWG WebIDL 2nd Edition specification corpus.

use crate::ir::{
    DomainSpec, EFFECT_AUDIO, EFFECT_CLIPBOARD, EFFECT_CRYPTO, EFFECT_DOM, EFFECT_GPU, EFFECT_NET,
    EFFECT_STORAGE,
};

macro_rules! domain {
    ($id:expr, $name:expr, $file:expr, $eff:expr, $sec:expr) => {
        DomainSpec { domain_id: $id, name: $name, file_name: $file, effect_mask: $eff, force_secure_context: $sec, source: include_str!(concat!("../specs/", $file)) }
    };
}

pub const STANDARD_DOMAIN_COUNT: usize = 9;

pub const STANDARD_CORPUS: [DomainSpec<'static>; STANDARD_DOMAIN_COUNT] = [
    domain!(1, "dom_events", "dom_events.webidl", EFFECT_DOM, false),
    domain!(2, "cssom", "cssom.webidl", EFFECT_DOM, false),
    domain!(3, "canvas2d", "canvas2d.webidl", EFFECT_DOM | EFFECT_GPU, false),
    domain!(4, "webgpu", "webgpu.webidl", EFFECT_GPU, true),
    domain!(5, "network", "network.webidl", EFFECT_NET, false),
    domain!(6, "storage", "storage.webidl", EFFECT_STORAGE, false),
    domain!(7, "webcrypto", "webcrypto.webidl", EFFECT_CRYPTO, true),
    domain!(8, "webaudio", "webaudio.webidl", EFFECT_AUDIO, false),
    domain!(9, "clipboard", "clipboard.webidl", EFFECT_CLIPBOARD, true),
];
