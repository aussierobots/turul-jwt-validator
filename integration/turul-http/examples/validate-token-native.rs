//! Validates a JWT on turul-rt, with no Tokio runtime and no reqwest in use.
//!
//! Set TURUL_JWKS (an https URL), TURUL_AUDIENCE and TURUL_TOKEN, then run:
//!   cargo run -p turul-http-integration --example validate-token-native
//!
//! TURUL_BACKEND=tokio runs the same program on turul-rt's Tokio backend.

use turul_jwt_validator::{JwtValidator, TurulHttpTransport};
use turul_rt::net::Net;

#[turul_rt::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let transport = TurulHttpTransport::new(Net::current()?)?;
    let validator = JwtValidator::new_with_transport(
        std::env::var("TURUL_JWKS")?,
        std::env::var("TURUL_AUDIENCE")?,
        transport,
    );
    let claims = validator.validate(&std::env::var("TURUL_TOKEN")?).await?;
    println!("token valid for {}", claims.sub);
    Ok(())
}
