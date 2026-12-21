// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// PivotHost — l'interpréteur pivot pour les chaînes EVM (voir PivotHostBase.sol pour tout
// le reste). Ici seulement : où sont rangés les octets des programmes. Chaque programme est
// le code d'un petit contrat (STOP ++ programme, non exécutable), relu par EXTCODECOPY :
// c'est la lecture la moins chère sur une EVM.
pragma solidity ^0.8.24;

import {PivotHostBase} from "./PivotHostBase.sol";

contract PivotHost is PivotHostBase {
    /// Taille maximale d'un morceau : un contrat ne dépasse pas 24 576 octets de code (EIP-170).
    uint256 private constant CHUNK = 24000;
    /// Morceaux suivants d'un programme trop long pour un seul contrat (le premier est programCode[id]).
    mapping(uint256 => address[]) private _more;

    constructor(uint256 fee_) PivotHostBase(fee_) {}

    function _chunk(bytes calldata part) private returns (address ptr) {
        bytes memory init = abi.encodePacked(hex"61", uint16(part.length + 1), hex"80600a3d393df3", hex"00", part);
        assembly {
            ptr := create(0, add(init, 32), mload(init))
        }
        if (ptr == address(0)) revert BadProgram();
    }

    function _put(uint256 id, bytes calldata program) internal override returns (address ptr) {
        if (program.length <= CHUNK) return _chunk(program);
        ptr = _chunk(program[:CHUNK]);
        for (uint256 p = CHUNK; p < program.length; p += CHUNK) _more[id].push(_chunk(program[p:p + CHUNK > program.length ? program.length : p + CHUNK]));
    }

    function _load(uint256 id) internal view override returns (bytes memory code) {
        address ptr = programCode[id];
        if (ptr == address(0)) revert UnknownProgram();
        address[] storage more = _more[id];
        uint256 n = more.length;
        uint256 total = ptr.code.length - 1;
        for (uint256 i = 0; i < n; i++) total += more[i].code.length - 1;
        code = new bytes(total);
        uint256 at = 0;
        for (uint256 i = 0; i <= n; i++) {
            address part = i == 0 ? ptr : more[i - 1];
            uint256 size = part.code.length - 1;
            assembly {
                extcodecopy(part, add(add(code, 32), at), 1, size)
            }
            at += size;
        }
    }
}
