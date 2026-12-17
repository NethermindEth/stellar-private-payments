use stellar_private_payments::types::EdwardsPoint as NativeEdwardsPoint;
use wasm_bindgen::prelude::*;

use super::convert::field_hex;

/// Point on the deployment's embedded twisted Edwards curve, with coordinates
/// in its proving curve's scalar field.
#[wasm_bindgen]
pub struct EdwardsPoint {
    inner: NativeEdwardsPoint,
}

#[wasm_bindgen]
impl EdwardsPoint {
    #[wasm_bindgen(getter)]
    pub fn x(&self) -> String {
        field_hex(&self.inner.x)
    }

    #[wasm_bindgen(getter)]
    pub fn y(&self) -> String {
        field_hex(&self.inner.y)
    }
}

impl From<&NativeEdwardsPoint> for EdwardsPoint {
    fn from(inner: &NativeEdwardsPoint) -> Self {
        Self {
            inner: inner.clone(),
        }
    }
}
