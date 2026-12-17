pragma circom 2.2.2;
// Baby JubJub, the twisted Edwards curve over BN254's scalar field, with
// circomlib's gadgets (BabyCheck, BabyDbl, EscalarMulFix, EscalarMulAny).

include "../../../circomlib/circuits/babyjub.circom";
include "../../../circomlib/circuits/escalarmulfix.circom";
include "../../../circomlib/circuits/escalarmulany.circom";

// Generator of the prime-order subgroup (circomlib's BASE8).
function embeddedGenerator() {
    return [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];
}
