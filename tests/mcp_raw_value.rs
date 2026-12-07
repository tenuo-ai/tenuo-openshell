use tenuo_openshell_middleware::{mcp, policy::McpOptions};
#[test]
fn raw_value_key_is_literal() {
    let body = br#"{"method":"tools/call","params":{"name":"read_logs","arguments":{"$serde_json::private::RawValue":"staging"}}}"#;
    let request = mcp::parse_body(body, &McpOptions::default()).unwrap();
    let mcp::McpRequest::ToolCall {
        arguments,
        document,
        ..
    } = request
    else {
        panic!("tool call")
    };
    assert_eq!(arguments["$serde_json::private::RawValue"], "staging");
    let stripped = mcp::strip_tenuo(&document).unwrap();
    let text = std::str::from_utf8(&stripped).unwrap();
    assert_eq!(tenuo::parse_json_strict(text).unwrap(), document);
}

#[test]
fn crash_input_preserves_arguments_and_strips_only_authority() {
    let body = include_bytes!("../fuzz/seeds/mcp_parse/raw-value-key.json");
    let mcp::McpRequest::ToolCall {
        arguments,
        document,
        ..
    } = mcp::parse_body(body, &McpOptions::default()).unwrap()
    else {
        panic!("tool call")
    };
    assert_eq!(arguments["$serde_json::private::RawValue"], "staging");
    assert_eq!(arguments["replicas"], 3);
    assert_eq!(arguments["service"], "payments");
    let stripped = mcp::strip_tenuo(&document).unwrap();
    let forwarded = tenuo::parse_json_strict(std::str::from_utf8(&stripped).unwrap()).unwrap();
    assert_eq!(forwarded["params"]["arguments"], arguments);
    assert!(forwarded.pointer("/params/_meta/tenuo").is_none());
}

#[test]
fn private_marker_keys_still_reject_duplicates() {
    let body = br#"{"method":"tools/call","params":{"name":"read_logs","arguments":{"$serde_json::private::RawValue":"staging","$serde_json::private::RawValue":"production"}}}"#;
    assert!(matches!(
        mcp::parse_body(body, &McpOptions::default()),
        Err(mcp::McpError::DuplicateKey)
    ));
}
