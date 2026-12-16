pragma circom 2.2.2;
// Original circuits from https://github.com/iden3/circomlib.git
// Adapted and modified by Nethermind

include "../../../circomlib/circuits/aliascheck.circom";
include "../../../circomlib/circuits/bitify.circom";

// Canonical decomposition of a field element into 254 bits, rejecting the
// in / in + p ambiguity. circomlib's Num2Bits_strict, renamed so every curve
// provides the same template.
template Num2BitsStrict() {
    signal input in;
    signal output out[254];

    component aliasCheck = AliasCheck();
    component n2b = Num2Bits(254);
    in ==> n2b.in;

    for (var i=0; i<254; i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> aliasCheck.in[i];
    }
}
