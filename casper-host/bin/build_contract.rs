#![doc = "Binary for building wasm files from odra contracts."]
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
#![no_std]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![allow(unused_imports, clippy::single_component_path_imports)]
use pivot_host_casper;

#[cfg(not(target_arch = "wasm32"))]
fn main() {}
