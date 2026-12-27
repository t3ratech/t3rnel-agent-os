# Social publishing: work in this repository

Design for three changes to the social publishing API, so that any caller can post safely. Nothing here is built yet. Everything needed is in this file and this repository. Write Rust, no Python.

| File | Change |
|---|---|
| `crates/t3rnel-social/src/providers/zernio.rs` | C-1 |
| `crates/t3rnel-social/src/queue.rs`, `publish.rs` | C-2 |
| `crates/t3rnel-api/src/social_fabric.rs`, `server.rs` | C-2, C-3 |

## The API after the change

`POST /api/social/publish` gains an optional `idempotency_key`: 8 to 128 characters matching `^[a-z0-9][a-z0-9:_-]{7,127}$`. All other fields stay as they are. The answer gains `replayed`:

```json
{"destination_id":"<uuid>","state":"PUBLISHED","platform_post_id":"...","platform_url":"https://...","error":null,"replayed":false}
```

The same account and key again sends nothing and returns the existing record with `"replayed":true`, whatever its state, for 90 days. A malformed key is a `400`. The other error answers do not change.

`GET /api/social/records/{destination_id}` is new: `200` with the same fields plus `account_id`, without `replayed`, or `404 {"error":"record not found"}`.

A LinkedIn account that posts through the `zernio` provider must name its organization in `credential_fields.organization_urn`, such as `urn:li:organization:123456789`. **This is a breaking settings change;** say so in the changelog.

## The changes

### C-1. A LinkedIn post always names its organization

In `ZernioProvider::platform_entry`, for platform `linkedin` only: read `account.credential_fields["organization_urn"]`. If it is missing, empty or does not start with `urn:li:organization:`, return `SocialError::InvalidConfig("linkedin accounts need credential_fields.organization_urn")`. Otherwise put it in `platformSpecificData.organizationUrn`.

Tests (new test module in the same file; build `SocialAccount` and `PostContent` with `serde_json::from_value`):
- `a_linkedin_post_names_its_organization`: `/platformSpecificData/organizationUrn` equals the setting.
- `a_linkedin_account_without_an_organization_is_refused`: missing, empty and `urn:li:person:1` are each `InvalidConfig`.
- `other_platforms_need_no_organization`: `threads` without the setting is `Ok`.

### C-2. Idempotency key

- The REST route validates `idempotency_key` (above) and passes `content_hash = "key:<key>"`. Without a key it keeps today's random value.
- New `Queue::find_by_hash(&self, account_id: &str, content_hash: &str) -> SocialResult<Option<DestinationRecord>>`, looking at the last 90 days of that account.
- New `Publisher::publish_once(&self, request: PublishRequest) -> SocialResult<(DestinationRecord, bool)>`. Under one `tokio::sync::Mutex` it does, in order: look up the record if the hash starts with `key:` and return `(record, true)` if found; run the existing content checks; enqueue; mark in flight if due now. It releases the lock before delivering. The lookup comes **before** the content checks, because those refuse a repeated hash.
- `Publisher::publish` keeps its signature and calls `publish_once`. `SocialFabric::publish` calls `publish_once` and adds `replayed` to the answer.

Tests:
- `the_same_key_sends_once_and_returns_the_first_record`
- `two_requests_at_once_with_one_key_send_once` (run both with `tokio::join!`; the provider fake counts one call)
- `the_same_key_on_another_account_is_a_new_post`
- `a_failed_record_is_replayed_not_resent`
- `without_a_key_nothing_changes`
- `a_malformed_key_is_a_400`: 7 characters, 129 characters, a space, a capital letter

### C-3. Read one record

`GET /api/social/records/{id}` next to the existing `/api/social/records` route, answering as above. Tests: a published record shows its address; an unknown id gives `404` and the exact body.

### Build, check, release

1. Building needs 3 GB of free disk.
2. Run the tests of `t3rnel-social` and `t3rnel-api`, then clippy for the workspace with `-D warnings`.
3. Live test on a scratch home and another port, with a fake provider address: post twice with one key, then read the record. Expected: the second answer has `"replayed":true` and the provider saw one call.
4. Do not replace a running daemon. Its LinkedIn accounts need the new setting first.

**Done when:** the tests pass, the live test shows one call, and the documentation describes the key, the new route and the new setting.
