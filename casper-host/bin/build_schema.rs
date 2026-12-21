#![doc = "Binary for building schema definitions from odra contracts."]
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
#![allow(unused_imports, redundant_imports)]
#![allow(clippy::single_component_path_imports)]
use pivot_host_casper;

#[cfg(all(not(odra_module = ""), not(target_arch = "wasm32")))]
extern "Rust" {
    fn casper_contract_schema() -> odra::schema::casper_contract_schema::ContractSchema;
}

#[cfg(all(not(odra_module = ""), not(target_arch = "wasm32")))]
fn main() {
    odra_build::contract_schema(unsafe { crate::casper_contract_schema() });
}

#[cfg(any(odra_module = "", target_arch = "wasm32"))]
fn main() {}
