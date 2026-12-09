use roleparty_contract_web::security::RequestSignInCodeRequest;
use roleparty_contract_web::security::RequestSignInCodeResponse;
use roleparty_contract_web::security::SecurityError;
use roleparty_contract_web::security::Session;
use roleparty_contract_web::security::SignInCodeSent;
use roleparty_contract_web::security::SignInRequest;
use roleparty_contract_web::security::SignInResponse;
use roleparty_contract_web::security::SignOutRequest;
use roleparty_contract_web::security::SignOutResponse;
use roleparty_contract_web::security::request_sign_in_code_response;
use roleparty_contract_web::security::security_service_client::SecurityServiceClient;
use roleparty_contract_web::security::security_service_server::SecurityService;
use roleparty_contract_web::security::security_service_server::SecurityServiceServer;
use roleparty_contract_web::security::sign_in_response;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tonic::transport::Server;

const VALID_CODE: &str = "ABCD1234";
const SESSION_ID: &str = "session";

struct FakeSecurity;

#[tonic::async_trait]
impl SecurityService for FakeSecurity {
    async fn request_sign_in_code(&self, _: Request<RequestSignInCodeRequest>) -> Result<Response<RequestSignInCodeResponse>, Status> {
        Ok(Response::new(RequestSignInCodeResponse { outcome: Some(request_sign_in_code_response::Outcome::Sent(SignInCodeSent {})) }))
    }

    async fn sign_in(&self, request: Request<SignInRequest>) -> Result<Response<SignInResponse>, Status> {
        let outcome = if request.get_ref().code == VALID_CODE {
            sign_in_response::Outcome::Session(Session { id: SESSION_ID.to_string(), expires_at: None })
        } else {
            sign_in_response::Outcome::Error(SecurityError::InvalidCode as i32)
        };
        Ok(Response::new(SignInResponse { outcome: Some(outcome) }))
    }

    async fn sign_out(&self, _: Request<SignOutRequest>) -> Result<Response<SignOutResponse>, Status> {
        Ok(Response::new(SignOutResponse {}))
    }
}

async fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(Server::builder().add_service(SecurityServiceServer::new(FakeSecurity)).serve_with_incoming(TcpListenerStream::new(listener)));
    format!("http://{address}")
}

fn sign_in_request(code: &str) -> SignInRequest {
    SignInRequest {
        email_address: "gimli@roleparty.app".to_string(),
        code: code.to_string(),
        device_public_key: vec![4; 65],
        device_name: "Gimli's laptop".to_string(),
    }
}

#[tokio::test]
async fn signs_in_with_a_valid_code() {
    let mut client = SecurityServiceClient::connect(start_server().await).await.unwrap();

    let response = client.sign_in(sign_in_request(VALID_CODE)).await.unwrap().into_inner();

    assert_eq!(response.outcome, Some(sign_in_response::Outcome::Session(Session { id: SESSION_ID.to_string(), expires_at: None })));
}

#[tokio::test]
async fn reports_an_invalid_code() {
    let mut client = SecurityServiceClient::connect(start_server().await).await.unwrap();

    let response = client.sign_in(sign_in_request("WRONG000")).await.unwrap().into_inner();

    let Some(sign_in_response::Outcome::Error(code)) = response.outcome else {
        panic!("expected an error, got {:?}", response.outcome);
    };
    assert_eq!(SecurityError::try_from(code), Ok(SecurityError::InvalidCode));
}
