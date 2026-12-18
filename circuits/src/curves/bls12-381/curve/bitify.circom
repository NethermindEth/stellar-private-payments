pragma circom 2.2.2;
// Original circuits from https://github.com/iden3/circomlib.git
// Adapted and modified by Nethermind

include "../../../circomlib/circuits/bitify.circom";

// Bit length of the scalar field modulus p.
function fieldBits() {
    return 255;
}

// Constrains the little-endian bits `in` to encode a value <= p - 1.
//
// Scanning from the most significant bit, eq[i] is 1 while bits n-1..i match
// those of p - 1. Where p - 1 has a 0 bit, a matching prefix forces a 0 bit.
template AliasCheckField(n) {
    signal input in[n];

    var q = -1;
    signal eq[n + 1];
    eq[n] <== 1;
    for (var k = 0; k < n; k++) {
        var i = n - 1 - k;
        if (((q >> i) & 1) == 1) {
            eq[i] <== eq[i + 1] * in[i];
        } else {
            eq[i + 1] * in[i] === 0;
            eq[i] <== eq[i + 1];
        }
    }
}

// Canonical decomposition of a field element into fieldBits() bits, rejecting
// the in / in + p ambiguity.
template Num2BitsStrict() {
    signal input in;
    signal output out[fieldBits()];

    component aliasCheck = AliasCheckField(fieldBits());
    component n2b = Num2Bits(fieldBits());
    in ==> n2b.in;

    for (var i=0; i<fieldBits(); i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> aliasCheck.in[i];
    }
}
