// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// PivotHost — interpréteur du format pivot pour les chaînes EVM.
//
// Un contrat pivot n'est plus traduit en Solidity : il est compilé hors chaîne en un
// petit programme (src/bytecode.ts), déposé ici une fois, puis exécuté tel quel.
// Chaque appel paie une commission fixe (`fee`) à l'exploitant de l'hôte.
//
// Cloisonnement : tous les programmes partagent ce contrat, donc
// - chaque programme a son propre espace de stockage : la table est indexée par son id,
//   donc un emplacement empilé à la main (même celui d'un voisin) reste dans SON espace.
//   Les textes longs sont dans l'espace 0, que seul l'hôte écrit ;
// - chaque programme a sa propre comptabilité (natif et jetons) et ne peut dépenser
//   que ce qu'il détient ;
// - un programme ne peut prélever des jetons que chez l'APPELANT de la transaction
//   (jamais chez un tiers qui aurait approuvé l'hôte pour un autre programme).
//
// NON AUDITÉ. Ne pas y déposer de valeur réelle.
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

abstract contract PivotHostBase {
    using SafeERC20 for IERC20;

    // erreurs de la machine de référence (mêmes noms que src/vm.ts)
    error NotPorted();
    error NotPayable();
    error RecordMissing();
    error ArithmeticOverflow();
    error DivisionByZero();
    error IncorrectNativeAmount();
    error MissingAuthorization();
    error InsufficientBalance();
    error NativeTransferFailed();
    // erreurs de l'hôte
    error BadProgram();
    error UnknownProgram();
    error UnknownEntry();
    error BadArguments();
    error FeeRequired();
    error FeeTooHigh();
    error NotOwner();
    error ZeroAddress();
    error Reentrancy();
    error CallTooDeep();
    error TextTooLong();
    error IndexOutOfBounds();
    error BadSignature();

    event ProgramDeployed(uint256 indexed id, address indexed deployer, address code);
    event FeeChanged(uint256 fee);
    event FeesWithdrawn(address indexed to, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    /// Plafond de la commission par appel : l'exploitant ne peut pas la monter au-delà.
    uint256 public constant MAX_FEE = 0.01 ether;

    address public owner;
    /// Commission par appel, en monnaie native.
    uint256 public fee;
    /// Commissions perçues, pas encore retirées.
    uint256 public feesAccrued;
    uint256 public programCount;
    /// Adresse du contrat qui porte le code du programme (lecture seule).
    mapping(uint256 => address) public programCode;
    /// Monnaie native détenue par chaque programme.
    mapping(uint256 => uint256) public nativeBalance;
    /// Jetons détenus par chaque programme.
    mapping(uint256 => mapping(address => uint256)) public tokenBalance;

    /// État des programmes, cloisonné par programme : un emplacement calculé ou empilé à la main
    /// par un programme ne désigne jamais que SON espace. L'espace 0 est celui de l'hôte (textes).
    mapping(uint256 => mapping(uint256 => uint256)) private _store;
    uint256 private _lock = 1;

    struct Frame {
        uint256 id;
        uint256 attached;
        uint256 pc;
        uint256 sp;
        uint256[] stack;
        uint256[] locals;
        /// adresse du programme en cours (voir programAddress)
        address self;
        /// qui l'appelle : un compte, ou le programme appelant
        address caller;
        /// profondeur des appels entre programmes
        uint256 depth;
        /// listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur
        uint256[] lists;
        /// comptes qui ont cosigné l'appel (en plus de l'appelant)
        address[] cosigners;
        /// sous-programmes en cours : adresses de retour, variables mises de côté, profondeur
        uint256[] rets;
        uint256[][] saved;
        uint256 csp;
    }

    /// Cosignatures déjà utilisées : empreinte de (message signé, signataire).
    mapping(bytes32 => bool) public cosignUsed;

    /// Programme désigné par une adresse de programme (0 : aucun).
    mapping(address => uint256) public programOf;

    /// Adresse d'un programme : c'est ce qu'il voit comme `self`, ce qu'un programme appelé voit
    /// comme appelant, et ce qu'on vise pour l'appeler ou le payer. Personne n'en détient la clé.
    function programAddress(uint256 id) public view returns (address) {
        return address(uint160(uint256(keccak256(abi.encode("pivot-program", address(this), id)))));
    }

    constructor(uint256 fee_) {
        if (fee_ > MAX_FEE) revert FeeTooHigh();
        owner = msg.sender;
        fee = fee_;
        emit OwnershipTransferred(address(0), msg.sender);
        emit FeeChanged(fee_);
    }

    // ───────────────────────────── exploitant

    function setFee(uint256 fee_) external {
        if (msg.sender != owner) revert NotOwner();
        if (fee_ > MAX_FEE) revert FeeTooHigh();
        fee = fee_;
        emit FeeChanged(fee_);
    }

    function withdrawFees(address payable to) external {
        if (msg.sender != owner) revert NotOwner();
        if (to == address(0)) revert ZeroAddress();
        if (_lock != 1) revert Reentrancy();
        uint256 amount = feesAccrued;
        feesAccrued = 0;
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert NativeTransferFailed();
        emit FeesWithdrawn(to, amount);
    }

    function transferOwnership(address newOwner) external {
        if (msg.sender != owner) revert NotOwner();
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    // ───────────────────────────── programmes

    /// Dépose un programme pivot compilé. Il est immuable ; son identifiant est renvoyé.
    function deploy(bytes calldata program) external returns (uint256 id) {
        uint256 n = program.length;
        if (n < 4 || n > 65535 || program[0] != "P" || program[1] != "V" || program[2] != "1") revert BadProgram();
        if (4 + uint256(uint8(program[3])) * 6 > n) revert BadProgram();
        id = ++programCount;
        address ptr = _put(id, program);
        programCode[id] = ptr;
        programOf[programAddress(id)] = id;
        emit ProgramDeployed(id, msg.sender, ptr);
    }

    /// Lecture brute de l'état d'un programme (gratuite, hors transaction).
    function peek(uint256 id, uint256 state, bool keyed, uint256 key, uint256 offset) external view returns (uint256) {
        unchecked {
            return _store[id][_slot(id, state, keyed, key) + offset];
        }
    }

    /// Appelle le point d'entrée `entry` du programme `id`. `args` : un mot de 32 octets par argument.
    /// msg.value = commission + montant joint à l'appel.
    function call(uint256 id, uint256 entry, bytes calldata args) external payable returns (uint256 result) {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        if (msg.value < fee) revert FeeRequired();
        bytes memory code = _load(id);
        if (entry >= _u8(code, 3)) revert UnknownEntry();
        uint256 h = 4 + entry * 6;
        uint256 flags = _u8(code, h + 4);
        if (flags & 2 != 0) revert NotPorted();
        Frame memory f;
        f.id = id;
        f.self = programAddress(id);
        f.caller = msg.sender;
        f.attached = msg.value - fee;
        if (f.attached != 0) {
            if (flags & 1 == 0) revert NotPayable();
            nativeBalance[id] += f.attached;
        }
        feesAccrued += fee;
        uint256 nParams = _u8(code, h + 2);
        if (args.length < nParams * 32) revert BadArguments();
        f.locals = new uint256[](_u8(code, h + 3));
        for (uint256 i = 0; i < nParams; i++) f.locals[i] = uint256(bytes32(args[i * 32:i * 32 + 32]));
        _bind(f, entry, nParams, args);
        f.stack = new uint256[](64);
        f.pc = _u16(code, h);
        result = _run(f, code);
        _lock = 1;
    }

    /// Ce qui suit les arguments, dans cet ordre : textes longs et listes, puis cosignatures.
    ///   texte long   : rang de l'argument (1 octet), longueur (2 octets), octets
    ///   liste        : 0xFE, rang de l'argument (1 octet), nombre d'éléments (2 octets), un mot par élément
    ///   cosignature  : 0xFF, 0x0061, nonce (32 octets), r (32), s (32), v (1)
    function _bind(Frame memory f, uint256 entry, uint256 nParams, bytes calldata args) private {
        uint256 p = nParams * 32;
        uint256 rest = args.length - p;
        f.lists = new uint256[](rest / 32);
        address[] memory cosigners = new address[](rest / 100);
        uint256 lp;
        uint256 nc;
        uint256 signedEnd = args.length;
        while (p < args.length) {
            if (p + 3 > args.length) revert BadArguments();
            uint256 index = uint8(args[p]);
            if (index == 0xff) {
                if (uint16(bytes2(args[p + 1:p + 3])) != 97 || p + 100 > args.length) revert BadArguments();
                if (nc == 0) signedEnd = p;
                cosigners[nc++] = _cosigner(f, entry, args[:signedEnd], args[p + 3:p + 100]);
                p += 100;
                continue;
            }
            if (nc != 0) revert BadArguments();
            if (index == 0xfe) {
                if (p + 4 > args.length) revert BadArguments();
                index = uint8(args[p + 1]);
                uint256 n = uint16(bytes2(args[p + 2:p + 4]));
                p += 4;
                if (index >= nParams || p + n * 32 > args.length) revert BadArguments();
                f.locals[index] = (lp << 16) | n;
                for (uint256 i = 0; i < n; i++) f.lists[lp++] = uint256(bytes32(args[p + i * 32:p + i * 32 + 32]));
                p += n * 32;
            } else {
                uint256 len = uint16(bytes2(args[p + 1:p + 3]));
                if (index >= nParams || p + 3 + len > args.length) revert BadArguments();
                f.locals[index] = _intern(args[p + 3:p + 3 + len]);
                p += 3 + len;
            }
        }
        assembly {
            mstore(cosigners, nc)
        }
        f.cosigners = cosigners;
    }

    /// Ce qu'un cosignataire signe (signature de message Ethereum, EIP-191, sur ces 32 octets) :
    /// la chaîne, cet interpréteur, le programme, le point d'entrée, les arguments (avec textes et
    /// listes), l'appelant, le montant joint, et un nonce de son choix. Une signature ne sert qu'une fois.
    function cosignDigest(uint256 id, uint256 entry, bytes calldata args, address caller, uint256 value, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode("PivotCosign", block.chainid, address(this), id, entry, keccak256(args), caller, value, nonce));
    }

    function _cosigner(Frame memory f, uint256 entry, bytes calldata args, bytes calldata sig) private returns (address signer) {
        bytes32 digest = cosignDigest(f.id, entry, args, f.caller, f.attached, uint256(bytes32(sig[0:32])));
        signer = ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), uint8(sig[96]), bytes32(sig[32:64]), bytes32(sig[64:96]));
        bytes32 once = keccak256(abi.encode(digest, signer));
        if (signer == address(0) || cosignUsed[once]) revert BadSignature();
        cosignUsed[once] = true;
    }

    // ───────────────────────────── interpréteur

    /// Range les octets d'un programme ; renvoie l'adresse où ils sont (pour information).
    function _put(uint256 id, bytes calldata program) internal virtual returns (address);

    /// Relit les octets d'un programme ; `UnknownProgram` s'il n'existe pas.
    function _load(uint256 id) internal view virtual returns (bytes memory code);

    function _u8(bytes memory c, uint256 p) private pure returns (uint256 v) {
        assembly {
            v := byte(0, mload(add(add(c, 32), p)))
        }
    }

    function _u16(bytes memory c, uint256 p) private pure returns (uint256 v) {
        assembly {
            v := shr(240, mload(add(add(c, 32), p)))
        }
    }

    function _u32(bytes memory c, uint256 p) private pure returns (uint256 v) {
        assembly {
            v := shr(224, mload(add(add(c, 32), p)))
        }
    }

    function _w(bytes memory c, uint256 p) private pure returns (uint256 v) {
        assembly {
            v := mload(add(add(c, 32), p))
        }
    }

    function _slot(uint256 id, uint256 state, bool keyed, uint256 key) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(id, state, keyed, key)));
    }

    function _fail(uint256 selector) private pure {
        assembly {
            mstore(0, shl(224, selector))
            revert(0, 4)
        }
    }

    /// SHA-256 des n mots du haut de la pile, mis bout à bout.
    function _hash(Frame memory f, uint256 n) private pure {
        f.sp -= n;
        bytes memory b = new bytes(n * 32);
        for (uint256 i = 0; i < n; i++) {
            uint256 w = f.stack[f.sp + i];
            assembly {
                mstore(add(add(b, 32), mul(i, 32)), w)
            }
        }
        _push(f, uint256(sha256(b)));
    }

    /// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.
    function _ots(Frame memory f, uint256 key, uint256 digest, uint256 l) private pure returns (bool) {
        uint256 start = l >> 16;
        if ((l & 0xffff) != 67 || start + 67 > f.lists.length) return false;
        bytes memory ends = new bytes(67 * 32);
        uint256 sum = 0;
        for (uint256 i = 0; i < 67; i++) {
            uint256 d;
            if (i < 64) {
                d = (digest >> (252 - 4 * i)) & 15;
                sum += 15 - d;
            } else d = (sum >> (4 * (66 - i))) & 15;
            bytes32 x = bytes32(f.lists[start + i]);
            for (uint256 j = d; j < 15; j++) x = sha256(abi.encodePacked(x, uint8(i), uint8(j)));
            assembly {
                mstore(add(add(ends, 32), mul(i, 32)), x)
            }
        }
        return uint256(sha256(ends)) == key;
    }

    function _push(Frame memory f, uint256 v) private pure {
        f.stack[f.sp++] = v;
    }

    function _pop(Frame memory f) private pure returns (uint256) {
        return f.stack[--f.sp];
    }

    function _run(Frame memory f, bytes memory c) private returns (uint256) {
        while (true) {
            uint256 op = _u8(c, f.pc++);
            if (op == 0x01) {
                _push(f, _w(c, f.pc));
                f.pc += 32;
            } else if (op == 0x02) {
                _push(f, _u8(c, f.pc++));
            } else if (op == 0x10) {
                _push(f, f.locals[_u8(c, f.pc++)]);
            } else if (op == 0x11) {
                f.locals[_u8(c, f.pc++)] = _pop(f);
            } else if (op == 0x12) {
                _push(f, uint256(uint160(f.caller)));
            } else if (op == 0x13) {
                _push(f, uint256(uint160(f.self)));
            } else if (op == 0x14) {
                _push(f, block.timestamp);
            } else if (op == 0x15) {
                _push(f, f.attached);
            } else if (op == 0x16) {
                _pop(f);
            } else if (op == 0x17) {
                // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire
                uint256 who = f.stack[f.sp - 1];
                bool yes = who == uint256(uint160(f.caller));
                for (uint256 i = 0; i < f.cosigners.length && !yes; i++) yes = who == uint256(uint160(f.cosigners[i]));
                f.stack[f.sp - 1] = yes ? 1 : 0;
            } else if (op == 0x20) {
                _push(f, _slot(f.id, _u8(c, f.pc++), true, _pop(f)));
            } else if (op == 0x21) {
                _push(f, _slot(f.id, _u8(c, f.pc++), false, 0));
            } else if (op == 0x22) {
                unchecked {
                    f.stack[f.sp - 1] += _u8(c, f.pc++);
                }
            } else if (op == 0x23) {
                _push(f, _store[f.id][_pop(f)]);
            } else if (op == 0x24) {
                uint256 slot = _pop(f);
                _store[f.id][slot] = _pop(f);
            } else if (op == 0x25) {
                if (_store[f.id][f.stack[f.sp - 1]] == 0) revert RecordMissing();
            } else if (op == 0x26) {
                uint256 slot = _pop(f);
                if (_store[f.id][slot] != 0) _fail(_u32(c, f.pc));
                _store[f.id][slot] = 1;
                f.pc += 4;
            } else if (op == 0x27) {
                uint256 slot = _pop(f);
                uint256 n = _u8(c, f.pc++);
                unchecked {
                    for (uint256 i = 0; i <= n; i++) delete _store[f.id][slot + i];
                }
            } else if (op == 0x30) {
                uint256 r = _pop(f);
                f.stack[f.sp - 1] = _arith(_u8(c, f.pc), _u8(c, f.pc + 1), f.stack[f.sp - 1], r, _u32(c, f.pc + 2));
                f.pc += 6;
            } else if (op == 0x31) {
                uint256 r = _pop(f);
                f.stack[f.sp - 1] = _cmp(_u8(c, f.pc), _u8(c, f.pc + 1) != 0, f.stack[f.sp - 1], r) ? 1 : 0;
                f.pc += 2;
            } else if (op == 0x32) {
                f.stack[f.sp - 1] = f.stack[f.sp - 1] == 0 ? 1 : 0;
            } else if (op == 0x33) {
                uint256 r = _pop(f);
                f.stack[f.sp - 1] = _bit(_u8(c, f.pc), _u8(c, f.pc + 1), f.stack[f.sp - 1], r);
                f.pc += 2;
            } else if (op == 0x34) {
                f.stack[f.sp - 1] = _wrap(~f.stack[f.sp - 1], _u8(c, f.pc++));
            } else if (op == 0x35) {
                f.stack[f.sp - 1] = _wrap(f.stack[f.sp - 1], _u8(c, f.pc++));
            } else if (op == 0x36) {
                uint256 r = _pop(f);
                uint256 l = f.stack[f.sp - 1];
                bool less = _cmp(2, _u8(c, f.pc + 1) != 0, l, r);
                f.stack[f.sp - 1] = (_u8(c, f.pc) == 0) == less ? l : r;
                f.pc += 2;
            } else if (op == 0x37) {
                f.stack[f.sp - 1] = uint256(uint160(f.stack[f.sp - 1]));
            } else if (op == 0x40) {
                f.pc = _u16(c, f.pc);
            } else if (op == 0x41) {
                f.pc = _pop(f) == 0 ? _u16(c, f.pc) : f.pc + 2;
            } else if (op == 0x42) {
                f.pc = _pop(f) != 0 ? _u16(c, f.pc) : f.pc + 2;
            } else if (op == 0x43) {
                _fail(_u32(c, f.pc));
            } else if (op == 0x44) {
                _emit(f, _w(c, f.pc), _u8(c, f.pc + 32));
                f.pc += 33;
            } else if (op == 0x45 || op == 0x46) {
                uint256 v = op == 0x46 ? _pop(f) : 0;
                if (f.csp == 0) return v;
                // fin d'un sous-programme : on reprend chez l'appelant, avec ses variables
                f.csp--;
                f.pc = f.rets[f.csp];
                f.locals = f.saved[f.csp];
                _push(f, v);
            } else if (op == 0x18) {
                // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
                if (f.csp >= 16) revert CallTooDeep();
                if (f.rets.length == 0) {
                    f.rets = new uint256[](16);
                    f.saved = new uint256[][](16);
                }
                uint256 n = _u8(c, f.pc + 2);
                uint256[] memory locals = new uint256[](_u8(c, f.pc + 3));
                f.sp -= n;
                for (uint256 i = 0; i < n; i++) locals[i] = f.stack[f.sp + i];
                f.rets[f.csp] = f.pc + 4;
                f.saved[f.csp] = f.locals;
                f.csp++;
                f.locals = locals;
                f.pc = _u16(c, f.pc);
            } else if (op == 0x50) {
                uint256 n = _u8(c, f.pc++);
                f.sp -= n;
                uint256[] memory st = f.stack;
                uint256 at = f.sp;
                uint256 k;
                assembly {
                    k := keccak256(add(add(st, 32), mul(at, 32)), mul(n, 32))
                }
                _push(f, k);
            } else if (op == 0x60) {
                _native(f);
            } else if (op == 0x61) {
                _token(f);
            } else if (op == 0x65) {
                _push(f, nativeBalance[f.id]);
            } else if (op == 0x66) {
                _push(f, tokenBalance[f.id][address(uint160(_pop(f)))]);
            } else if (op == 0x67) {
                address who = address(uint160(_pop(f)));
                address token = address(uint160(_pop(f)));
                uint256 pid = programOf[who];
                _push(f, pid != 0 ? tokenBalance[pid][token] : IERC20(token).balanceOf(who));
            } else if (op == 0x68) {
                _push(f, IERC20Metadata(address(uint160(_pop(f)))).decimals());
            } else if (op == 0x70) {
                _xcall(f, c);
            } else if (op == 0x71) {
                uint256 len = _u16(c, f.pc);
                bytes memory lit = new bytes(len);
                uint256 from = f.pc + 2;
                // copie par mots (pas de MCOPY : absent des chaînes restées à « paris » et de PolkaVM)
                assembly {
                    for {
                        let i := 0
                    } lt(i, len) {
                        i := add(i, 32)
                    } {
                        mstore(add(add(lit, 32), i), mload(add(add(add(c, 32), from), i)))
                    }
                }
                f.pc = from + len;
                _push(f, _intern(lit));
            } else if (op == 0x72) {
                uint256 right = _pop(f);
                f.stack[f.sp - 1] = _intern(bytes.concat(_bytesOf(f.stack[f.sp - 1]), _bytesOf(right)));
            } else if (op == 0x73) {
                f.stack[f.sp - 1] = _intern(_decimal(f.stack[f.sp - 1]));
            } else if (op == 0x74) {
                uint256 w = f.stack[f.sp - 1];
                uint256 last = w & 0xff;
                f.stack[f.sp - 1] = last == 0xff ? _store[0][_slot(0, 255, true, w)] : (last > 31 ? 31 : last);
            } else if (op == 0x19) {
                _hash(f, _u8(c, f.pc++));
            } else if (op == 0x1a) {
                uint256 sig = _pop(f);
                uint256 digest = _pop(f);
                f.stack[f.sp - 1] = _ots(f, f.stack[f.sp - 1], digest, sig) ? 1 : 0;
            } else if (op == 0x75) {
                f.stack[f.sp - 1] &= 0xffff;
            } else if (op == 0x76) {
                uint256 i = _pop(f);
                uint256 l = f.stack[f.sp - 1];
                uint256 at = (l >> 16) + i;
                if (i >= (l & 0xffff) || at >= f.lists.length) revert IndexOutOfBounds();
                f.stack[f.sp - 1] = f.lists[at];
            } else {
                revert BadProgram();
            }
        }
        return 0;
    }

    function _emit(Frame memory f, uint256 topic, uint256 n) private {
        f.sp -= n;
        uint256[] memory st = f.stack;
        uint256 at = f.sp;
        uint256 id = f.id;
        assembly {
            log2(add(add(st, 32), mul(at, 32)), mul(n, 32), topic, id)
        }
    }

    function _wrap(uint256 v, uint256 ty) private pure returns (uint256) {
        uint256 bytes_ = ty & 0x7f;
        if (bytes_ == 0 || bytes_ >= 32) return v;
        if (ty & 0x80 == 0) return v & ((1 << (bytes_ * 8)) - 1);
        assembly {
            v := signextend(sub(bytes_, 1), v)
        }
        return v;
    }

    function _cmp(uint256 op, bool signed, uint256 l, uint256 r) private pure returns (bool) {
        if (op == 0) return l == r;
        if (op == 1) return l != r;
        if (signed) {
            int256 a = int256(l);
            int256 b = int256(r);
            if (op == 2) return a < b;
            if (op == 3) return a <= b;
            if (op == 4) return a > b;
            return a >= b;
        }
        if (op == 2) return l < r;
        if (op == 3) return l <= r;
        if (op == 4) return l > r;
        return l >= r;
    }

    function _bit(uint256 op, uint256 ty, uint256 l, uint256 r) private pure returns (uint256 v) {
        if (op == 0) return l & r;
        if (op == 1) return l | r;
        if (op == 2) return l ^ r;
        if (op == 3) return _wrap(r >= 256 ? 0 : l << r, ty);
        if (ty & 0x80 != 0) {
            assembly {
                v := sar(r, l)
            }
            return v;
        }
        return r >= 256 ? 0 : l >> r;
    }

    function _pow(uint256 b, uint256 e) private pure returns (uint256 r, bool ok) {
        unchecked {
            r = 1;
            while (e != 0) {
                if (e & 1 != 0) {
                    uint256 n = r * b;
                    if (b != 0 && n / b != r) return (0, false);
                    r = n;
                }
                e >>= 1;
                if (e != 0) {
                    uint256 s = b * b;
                    if (b != 0 && s / b != b) return (0, false);
                    b = s;
                }
            }
            return (r, true);
        }
    }

    /// Arithmétique vérifiée dans les bornes du type d'origine ; sinon échec avec `selector`.
    function _arith(uint256 op, uint256 ty, uint256 l, uint256 r, uint256 selector) private pure returns (uint256 v) {
        if ((op == 3 || op == 4) && r == 0) revert DivisionByZero();
        uint256 bits = (ty & 0x7f) * 8;
        if (bits == 0 || bits > 256) bits = 256;
        bool ok = true;
        unchecked {
            if (ty & 0x80 == 0) {
                if (op == 0) {
                    v = l + r;
                    ok = v >= l;
                } else if (op == 1) {
                    ok = l >= r;
                    v = l - r;
                } else if (op == 2) {
                    v = l * r;
                    ok = l == 0 || v / l == r;
                } else if (op == 3) {
                    v = l / r;
                } else if (op == 4) {
                    v = l % r;
                } else {
                    (v, ok) = _pow(l, r);
                }
                if (bits < 256 && v >> bits != 0) ok = false;
            } else {
                int256 a = int256(l);
                int256 b = int256(r);
                int256 x;
                if (op == 0) {
                    x = a + b;
                    ok = (b >= 0) == (x >= a);
                } else if (op == 1) {
                    x = a - b;
                    ok = (b >= 0) == (x <= a);
                } else if (op == 2) {
                    if (a != 0) {
                        ok = !(a == -1 && b == type(int256).min);
                        if (ok) {
                            x = a * b;
                            ok = x / a == b;
                        }
                    }
                } else if (op == 3) {
                    ok = !(a == type(int256).min && b == -1);
                    if (ok) x = a / b;
                } else if (op == 4) {
                    x = b == -1 ? int256(0) : a % b;
                } else {
                    ok = false;
                }
                if (ok && bits < 256) {
                    int256 lim = int256(1) << (bits - 1);
                    ok = x >= -lim && x < lim;
                }
                v = uint256(x);
            }
        }
        if (!ok) _fail(selector);
    }

    // ───────────────────────────── actifs (mêmes règles que la machine de référence)

    /// Paie `to` en monnaie native : un programme est crédité dans les comptes de l'hôte, un compte est payé réellement.
    function _payNative(uint256 id, address to, uint256 amount) private {
        if (nativeBalance[id] < amount) revert InsufficientBalance();
        nativeBalance[id] -= amount;
        uint256 pid = programOf[to];
        if (pid != 0) {
            nativeBalance[pid] += amount;
            return;
        }
        (bool ok, ) = payable(to).call{value: amount}("");
        if (!ok) revert NativeTransferFailed();
    }

    /// Pile : from, to, amount.
    function _native(Frame memory f) private {
        uint256 amount = _pop(f);
        address to = address(uint160(_pop(f)));
        address from = address(uint160(_pop(f)));
        if (from == f.caller && from != f.self) {
            // l'appelant ne paie en natif que par le montant joint, déjà crédité au programme
            if (f.attached != amount) revert IncorrectNativeAmount();
            if (to != f.self) _payNative(f.id, to, amount);
        } else if (from != f.self) {
            revert MissingAuthorization();
        } else if (to != f.self) {
            _payNative(f.id, to, amount);
        }
    }

    /// Pile : token, from, to, amount.
    function _token(Frame memory f) private {
        uint256 amount = _pop(f);
        address to = address(uint160(_pop(f)));
        address from = address(uint160(_pop(f)));
        address token = address(uint160(_pop(f)));
        uint256 pid = programOf[to];
        if (from == f.self) {
            if (to == f.self) return;
            if (tokenBalance[f.id][token] < amount) revert InsufficientBalance();
            tokenBalance[f.id][token] -= amount;
            // vers un autre programme : les jetons restent chez l'hôte, seul le compte change
            if (pid != 0) tokenBalance[pid][token] += amount;
            else IERC20(token).safeTransfer(to, amount);
        } else if (from == f.caller && f.depth == 0) {
            if (pid != 0) {
                tokenBalance[pid][token] += amount;
                IERC20(token).safeTransferFrom(from, address(this), amount);
            } else {
                IERC20(token).safeTransferFrom(from, to, amount);
            }
        } else {
            // jamais chez un tiers ni chez un programme appelant : leur autorisation ne vaut pas pour ce programme
            revert MissingAuthorization();
        }
    }

    // ───────────────────────────── textes
    // Un texte tient dans un mot : jusqu'à 31 octets, ils sont à gauche et la longueur est dans le
    // dernier octet. Au-delà (1 024 au plus), le mot est l'empreinte du contenu terminée par 0xFF, et
    // les octets sont rangés une fois pour toutes (commun à tous les programmes) : longueur, puis données.

    function _intern(bytes memory b) private returns (uint256 w) {
        uint256 n = b.length;
        if (n == 0) return 0;
        if (n <= 31) {
            uint256 shift = 8 * (32 - n);
            assembly {
                w := or(shl(shift, shr(shift, mload(add(b, 32)))), n)
            }
            return w;
        }
        if (n > 1024) revert TextTooLong();
        w = uint256(keccak256(b)) | 0xff;
        uint256 slot = _slot(0, 255, true, w);
        if (_store[0][slot] != 0) return w;
        _store[0][slot] = n;
        unchecked {
            for (uint256 i = 0; i * 32 < n; i++) {
                uint256 word;
                assembly {
                    word := mload(add(add(b, 32), mul(i, 32)))
                }
                uint256 left = n - i * 32;
                if (left < 32) word = (word >> (8 * (32 - left))) << (8 * (32 - left));
                _store[0][slot + 1 + i] = word;
            }
        }
    }

    function _bytesOf(uint256 w) private view returns (bytes memory b) {
        uint256 last = w & 0xff;
        if (last != 0xff) {
            uint256 n = last > 31 ? 31 : last;
            b = new bytes(n);
            if (n != 0) {
                assembly {
                    mstore(add(b, 32), and(w, not(0xff)))
                }
            }
            return b;
        }
        uint256 slot = _slot(0, 255, true, w);
        uint256 len = _store[0][slot];
        if (len == 0 || len > 1024) revert BadArguments();
        b = new bytes(len);
        unchecked {
            for (uint256 i = 0; i * 32 < len; i++) {
                uint256 word = _store[0][slot + 1 + i];
                assembly {
                    mstore(add(add(b, 32), mul(i, 32)), word)
                }
            }
        }
    }

    /// Écriture décimale d'un entier non signé.
    function _decimal(uint256 v) private pure returns (bytes memory b) {
        uint256 digits = 1;
        for (uint256 t = v; t >= 10; t /= 10) digits++;
        b = new bytes(digits);
        for (uint256 i = digits; i > 0; i--) {
            b[i - 1] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
    }

    /// Appel d'un autre programme. Code : entrée (1 octet), nombre d'arguments (1 octet).
    /// Pile : adresse visée, arguments. Empile le mot renvoyé (0 s'il n'y en a pas).
    function _xcall(Frame memory f, bytes memory c) private {
        uint256 entry = _u8(c, f.pc);
        uint256 n = _u8(c, f.pc + 1);
        f.pc += 2;
        if (f.depth >= 8) revert CallTooDeep();
        Frame memory g;
        f.sp -= n;
        g.self = address(uint160(f.stack[f.sp - 1]));
        g.id = programOf[g.self];
        if (g.id == 0) revert UnknownProgram();
        bytes memory code = _load(g.id);
        if (entry >= _u8(code, 3)) revert UnknownEntry();
        uint256 h = 4 + entry * 6;
        if (_u8(code, h + 4) & 2 != 0) revert NotPorted();
        if (_u8(code, h + 2) != n) revert BadArguments();
        g.caller = f.self;
        g.depth = f.depth + 1;
        g.locals = new uint256[](_u8(code, h + 3));
        for (uint256 i = 0; i < n; i++) g.locals[i] = f.stack[f.sp + i];
        g.stack = new uint256[](64);
        g.pc = _u16(code, h);
        f.stack[f.sp - 1] = _run(g, code);
    }
}
