pub mod cron;
pub mod iconlib;
pub mod luckypanel;
pub mod luckypanel_lp;
pub mod modules;
pub mod system;
pub mod webservice;
pub mod webterminal;

use crate::state::{AppState, CachedAsset};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tower_http::compression::CompressionLayer;

pub fn parse_body(b: &Bytes) -> Value {
    if b.is_empty() {
        return json!({});
    }
    serde_json::from_slice::<Value>(b).unwrap_or_else(|_| {
        let s = String::from_utf8_lossy(b);
        serde_json::from_str::<Value>(&s).unwrap_or_else(|_| json!({"_raw": s.to_string()}))
    })
}

pub fn q(uri: &Uri, key: &str) -> Option<String> {
    uri.query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    })
}

pub fn q_bool(uri: &Uri, key: &str) -> Option<bool> {
    q(uri, key).map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
}

pub fn page_params(uri: &Uri) -> (usize, usize) {
    let ps = q(uri, "pageSize").and_then(|v| v.parse().ok()).unwrap_or(20).clamp(1, 500);
    let page: usize = q(uri, "page").and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
    (ps, page.saturating_sub(1))
}

pub fn api_router() -> Router<Arc<AppState>> {
    Router::new()
        // ---- auth / meta / system ----
        .route("/info", get(system::info))
        .route("/login/challenge", get(system::login_challenge))
        .route("/login", post(system::login))
        .route("/logout", put(system::logout))
        .route("/login/passkey/begin", post(system::passkey_unavailable))
        .route("/login/passkey/finish", post(system::passkey_unavailable))
        .route("/temp-access-tickets", post(system::issue_temp_ticket))
        .route("/baseconfigure", get(system::get_baseconfigure).put(system::put_baseconfigure).post(system::put_baseconfigure))
        .route("/baseconfigure/resource-usage", get(system::resource_usage))
        .route("/netinterfaces", get(system::netinterfaces).put(modules::generic_ok))
        .route("/ipregtest", get(system::ipregtest))
        .route("/ntp/sync", post(system::ntp_sync))
        .route("/password/verify", put(system::password_verify))
        .route("/twofapassword", get(system::twofa_password))
        .route("/2fa/setting", get(system::twofa_setting).put(system::twofa_setting))
        .route("/modules/list", get(system::modules_list))
        .route("/modules/hidden", put(system::modules_hidden))
        .route("/modules/reset-config", post(system::modules_reset_config))
        .route("/modules/{key}/maintenance", get(system::module_maintenance))
        .route("/modules/{key}/backup", get(system::module_backup))
        .route("/modules/{key}/restore", get(system::module_restore).post(system::module_restore))
        .route("/modules/{key}/reset", post(system::module_reset))
        .route("/modules/{key}/2fa/status", get(system::module_2fa_status))
        .route("/modules/{key}/2fa/config", get(system::module_2fa_config).put(system::module_2fa_config).post(system::module_2fa_config))
        .route("/modules/{key}/verify2fa", post(system::module_verify_2fa))
        .route("/status", get(system::status))
        .route("/status/module-overview", get(system::module_overview))
        .route("/status/storage-capacity", get(system::storage_capacity))
        .route("/status/host-overview", get(system::host_overview))
        .route("/status/host-connections", get(system::host_connections))
        .route("/status/host-processes", get(system::host_processes))
        .route("/status/host-process-kill", get(system::host_process_kill).post(system::host_process_kill))
        .route("/status/history/meta", get(system::history_meta))
        .route("/status/history", get(system::history))
        .route("/status/history/clear", get(system::history_clear).post(system::history_clear))
        .route("/status/history/process-ranks", get(system::history_process_ranks))
        .route("/status/ws", get(system::status_ws))
        .route("/logs", get(system::logs).post(system::logs))
        .route("/configure", get(system::configure_export).post(system::configure_import))
        .route("/getfilebase64", get(system::getfilebase64))
        .route("/restoreconfigureconfirm", get(system::restore_configure))
        .route("/reboot_program", get(system::reboot_program))
        .route("/lucky/service", put(system::lucky_service))
        .route("/update/status", get(system::update_status).put(system::update_status))
        .route("/update/comfire", put(system::update_status))
        .route("/update/download", get(system::update_status).post(system::update_status))
        .route("/update/task", get(system::update_status).post(system::update_status))
        .route("/update/task/{key}", get(system::update_status).post(system::update_status).delete(system::update_status))
        .route("/update/online/catalog", get(system::update_status).post(system::update_status))
        .route("/update/online/probe", get(system::update_status).post(system::update_status))
        .route("/update/online/readme", get(system::update_status).post(system::update_status).delete(system::update_status))
        .route("/update/online/sources", get(system::update_status).post(system::update_status))
        .route("/update/storage", get(system::update_status))
        .route("/about-content", get(luckypanel::about_content_get).put(luckypanel::about_content_put))
        .route("/backgrounds", get(luckypanel::backgrounds_get).post(luckypanel::backgrounds_upload))
        .route("/backgrounds/{key}", get(luckypanel::background_get).delete(luckypanel::background_delete))
        .route("/frontend-preferences", put(luckypanel::frontend_preferences_put))
        .route("/frontend-preferences/directory-pins", get(luckypanel::directory_pins_get).patch(luckypanel::directory_pins_patch))
        .route("/loginappearance/preview", post(luckypanel::loginappearance_preview))
        .route("/clientidentity/settings", get(system::clientidentity).put(system::clientidentity))
        .route("/clientidentity/preview", post(system::clientidentity_preview))
        .route("/oauth/status", get(system::oauth_status))
        .route("/oauth/login", get(system::oauth_login).post(system::oauth_login))
        .route("/oauth/tmpcode", get(system::oauth_tmpcode).put(system::oauth_tmpcode))
        .route("/oauth/userinfo", get(system::oauth_userinfo))
        .route("/account-recovery/request", post(system::account_recovery))
        .route("/account-recovery/status", post(system::account_recovery))
        .route("/account-recovery/complete", post(system::account_recovery))
        .route("/firewall/status", get(system::firewall_status))
        .route("/firewall/detect", get(system::firewall_status).post(system::firewall_status))
        .route("/firewall/recovery", get(system::firewall_status).post(system::firewall_status))
        .route("/firewall/recovery/{key}", get(system::firewall_status))
        .route("/firewall/recovery/apply", post(system::firewall_status).get(system::firewall_status))
        .route("/firewall/recovery/plans", get(system::firewall_status).post(system::firewall_status))
        .route("/logscenter", get(modules::logs_center))
        .route("/logscenter/query", get(modules::logs_center_query))
        .route("/logscenter/stats", get(system::logs_center_stats))
        .route("/logscenter/config", get(modules::logscenter_config).put(modules::logscenter_config))
        .route("/logscenter/locations", get(modules::logscenter_locations).post(modules::generic_ok))
        .route("/logscenter/locations/{key}", get(modules::logscenter_locations).put(modules::generic_ok).delete(modules::generic_ok))
        .route("/logscenter/locations/validate", post(modules::generic_ok))
        .route("/logscenter/streams", get(modules::logscenter_streams))
        .route("/logscenter/stream", get(modules::logscenter_stream).delete(modules::generic_ok))
        .route("/logscenter/storage", get(modules::logscenter_storage))
        .route("/logscenter/{*rest}", get(modules::logscenter_fallback).post(modules::generic_ok).put(modules::generic_ok).delete(modules::generic_ok))
        // ---- webservice ----
        .route("/webservice/rules", get(webservice::list_rules).post(webservice::create_rule))
        .route("/webservice", get(webservice::list_rules).post(webservice::create_rule))
        .route("/webservice/rules_lite", get(webservice::rules_lite))
        .route("/webservice/rule/{key}", get(webservice::get_rule).put(webservice::update_rule).delete(webservice::delete_rule))
        .route("/webservice/rule/{rule_key}/{sub_key}", get(webservice::get_sub_rule))
        .route("/webservice/rule/{rule_key}/{sub_key}/{opt}", get(webservice::rule_option_get))
        .route("/webservice/ruleorderadjustment", put(webservice::rule_order))
        .route("/webservice/groups", get(webservice::groups_list).post(webservice::group_create).put(webservice::group_update).delete(webservice::group_delete))
        .route("/webservice/groups/orderadjustment", put(webservice::groups_order))
        .route("/webservice/groups/subrulecount", get(webservice::groups_subrule_count))
        .route("/webservice/settings", get(webservice::get_settings).put(webservice::put_settings).post(webservice::put_settings))
        .route("/webservice/frontend-state", get(webservice::get_frontend_state).put(webservice::put_frontend_state).post(webservice::put_frontend_state))
        .route("/webservice/auth-pages", get(webservice::get_auth_pages).put(webservice::put_auth_pages).post(webservice::put_auth_pages))
        .route("/webservice/auth-pages/preview", post(webservice::auth_pages_preview).put(webservice::auth_pages_preview))
        .route("/webservice/error-responses", get(webservice::get_error_responses).put(webservice::put_error_responses).post(webservice::put_error_responses))
        .route("/webservice/error-responses/preview", post(webservice::error_responses_preview).put(webservice::error_responses_preview))
        .route("/webservice/user-agent-filter", get(webservice::get_ua_filter).put(webservice::put_ua_filter).post(webservice::put_ua_filter))
        .route("/webservice/user-agent-filter/check", post(webservice::check_ua_filter))
        .route("/webservice/cgi", post(webservice::cgi_create))
        .route("/webservice/cgi/list", get(webservice::cgi_list))
        .route("/webservice/cgi/selectlist", get(webservice::cgi_selectlist))
        .route("/webservice/cgi/{key}", get(webservice::cgi_get).put(webservice::cgi_update).delete(webservice::cgi_delete))
        .route("/webservice/cgi/{key}/{sub}", put(webservice::cgi_sub_update))
        .route("/webservice/message-callback-channels", get(webservice::message_callback_channels))
        .route("/webservice/lightpanel/configtemplate", post(luckypanel::configtemplate))
        .route("/webservice/luckypanel/navigation-intent", post(luckypanel::navigation_intent))
        .route("/lightpanel/v1", any(luckypanel_lp::lightpanel_dispatch))
        .route("/lightpanel/v1/{*rest}", any(luckypanel_lp::lightpanel_dispatch))
        .route("/webservice/logs", get(webservice::webservice_logs))
        .route("/webservice/lastlogs", get(webservice::webservice_lastlogs))
        .route("/webservice/tipinfo", get(webservice::tipinfo))
        .route("/webservice/tipread", put(webservice::tipread).post(webservice::tipread))
        .route("/webservice/human-verification", get(webservice::human_verification).put(webservice::human_verification).post(webservice::human_verification))
        .route("/webservice/openapi/webseivce/update", put(webservice::removed_route_404))
        .route("/webservice/openapi/webservice/update", put(webservice::removed_route_404))
        .route("/webservice/statistics/clear", post(webservice::statistics_clear))
        .route("/webservice/statistics/summary", get(webservice::statistics_summary))
        .route("/webservice/statistics/meta", get(webservice::statistics_meta))
        .route("/webservice/statistics/export", get(webservice::statistics_export))
        .route("/webservice/statistics/import", post(webservice::statistics_import))
        .route("/webservice/statistics/storage/usage", get(webservice::statistics_storage_usage))
        .route("/webservice/statistics/storage/thresholds", get(webservice::statistics_storage_thresholds))
        .route("/webservice/statistics/capabilities", get(webservice::statistics_capabilities))
        .route("/webservice/statistics/daily", get(webservice::statistics_daily))
        .route("/webservice/statistics/daily/insights", get(webservice::statistics_daily_insights))
        .route("/webservice/statistics/daily/subnet-details", get(webservice::statistics_daily_subnet_details))
        .route("/webservice/statistics/diagnosis", get(webservice::statistics_diagnosis))
        .route("/webservice/statistics/history", get(webservice::statistics_history))
        .route("/webservice/statistics/realtime", get(webservice::statistics_realtime))
        .route("/webservice/statistics/sites", get(webservice::statistics_sites))
        .route("/webservice/statistics/rankings", get(webservice::statistics_rankings))
        .route("/webservice/statistics/ip-profile", get(webservice::statistics_ip_profile))
        .route("/webservice/statistics/events", get(webservice::statistics_events))
        .route("/webservice/statistics/events/{id}", get(webservice::statistics_event_detail))
        .route("/webservice/statistics/geo/aggregate", get(webservice::statistics_geo_aggregate))
        .route("/webservice/statistics/geo/rebuild", post(webservice::statistics_geo_rebuild))
        .route("/webservice/statistics/geo/rebuild/status", get(webservice::statistics_geo_rebuild_status))
        .route("/webservice/statistics/geo/rebuild/cancel", post(webservice::statistics_geo_rebuild_cancel))
        .route("/webservice/statistics/import/status", get(webservice::statistics_import_status))
        .route("/webservice/statistics/import/cancel", post(webservice::statistics_import_cancel))
        .route("/webservice/statistics/import/start", post(webservice::statistics_import_start))
        .route("/webservice/statistics/ip-info-refresh", get(webservice::statistics_ip_info_refresh).post(webservice::statistics_ip_info_refresh))
        .route("/webservice/statistics/ip-info-refresh/cancel", post(webservice::statistics_ip_info_refresh_cancel))
        .route("/webservice/statistics/recent-ips", get(webservice::statistics_recent_ips))
        .route("/webservice/statistics/recent-ips/visits", get(webservice::statistics_recent_ips_visits))
        .route("/webservice/statistics/scopes/summary", get(webservice::statistics_scopes_summary))
        .route("/webservice/statistics/waf/events", get(webservice::statistics_waf_events))
        .route("/webservice/statistics/waf/events/{id}/export", get(webservice::statistics_waf_event_export))
        .route("/webservice/statistics/waf/events/{id}/disposition", put(webservice::statistics_waf_event_disposition))
        .route("/webservice/statistics/waf/live", get(webservice::statistics_waf_live))
        .route("/webservice/statistics/waf/summary", get(webservice::statistics_waf_summary))
        .route("/webservice/statistics/waf/transactions", get(webservice::statistics_waf_transactions))
        .route("/webservice/statistics/waf/transactions/{id}/evidence", get(webservice::statistics_waf_transaction_evidence))
        .route("/webservice/statistics/connections/summary", get(webservice::statistics_connections_summary))
        .route("/webservice/statistics/connections/realtime", get(webservice::statistics_connections_realtime))
        .route("/webservice/statistics/connections/history", get(webservice::statistics_connections_history))
        .route("/webservice/statistics/clock/confirm", post(webservice::statistics_clock_confirm))
        .route("/webservice/statistics/daily/samples", get(webservice::statistics_daily_samples_get).delete(webservice::statistics_daily_samples_delete))
        .route("/webservice/statistics/ip-access-logs", get(webservice::statistics_ip_access_logs))
        .route("/webservice/statistics/log-search", get(webservice::statistics_log_search))
        .route("/webservice/statistics/waf/logs", get(webservice::statistics_waf_logs))
        .route("/webservice/webauth/sessions", get(webservice::webauth_sessions))
        .route("/webservice/webauth/sessions/{session}", delete(webservice::webauth_session_delete))
        .route("/webservice/webauth/sessions/clear-subrule", post(webservice::webauth_sessions_clear_subrule))
        .route("/webservice/webauth/sessions/delete", post(webservice::webauth_sessions_delete_post))
        .route("/webservice/webauth/sessions/clear", post(webservice::webauth_sessions_clear))
        .route("/webservice/custom-configuration/check", post(webservice::custom_config_check))
        .route("/webservice/discovery/platform-services", get(webservice::discovery_platform_services))
        .route("/webservice/discovery/active", get(webservice::discovery_active))
        .route("/webservice/discovery/latest", get(webservice::discovery_latest))
        .route("/webservice/discovery/start", post(webservice::discovery_start))
        .route("/webservice/discovery/cancel", post(webservice::discovery_cancel))
        .route("/webservice/discovery/skip-host", post(webservice::discovery_skip_host))
        .route("/webservice/discovery/status/{job}", get(webservice::discovery_status))
        .route("/webservice/{rule_key}/frontRulesDisplayModeChange/{mode}", put(webservice::front_display_mode))
        .route("/webservice/{rule_key}/disconnect/{conn}", delete(webservice::disconnect_conn))
        .route("/webservice/{rule_key}/subrulegrouporderupdate", put(webservice::rule_order))
        .route("/webservice/{rule_key}/group-subrule-order", patch(webservice::rule_order))
        .route("/webservice/{rule_key}/{sub_key}/config", get(webservice::get_sub_rule).put(webservice::update_sub_rule_config).delete(webservice::delete_sub_rule))
        .route("/webservice/{rule_key}/{sub_key}/group", patch(webservice::update_sub_rule_group))
        .route("/webservice/{rule_key}/{sub_key}/backend-pool", put(webservice::update_backend_pool))
        .route("/webservice/{rule_key}/{sub_key}/backend-pool/status", get(webservice::backend_pool_status))
        .route("/webservice/{rule_key}/{sub_key}/dynamic-target-port/status", get(webservice::dynamic_target_port_status))
        .route("/webservice/{rule_key}/{sub_key}/backend-errors", get(webservice::backend_errors))
        .route("/webservice/{rule_key}/{sub_key}/cache/status", get(webservice::cache_status))
        .route("/webservice/{rule_key}/{sub_key}/cache/prune", post(webservice::cache_prune))
        .route("/webservice/{rule_key}/{sub_key}/edit-snapshot", get(webservice::edit_snapshot))
        .route("/webservice/{rule_key}/{sub_key}/accessdetail", get(webservice::access_detail))
        .route("/webservice/{rule_key}/accessdetail", get(webservice::rule_level_access_detail))
        .route("/webservice/{rule_key}/{sub_key}/logs", get(webservice::rule_logs))
        .route("/webservice/{rule_key}/{sub_key}/lastlogs", get(webservice::rule_lastlogs))
        .route("/webservice/{rule_key}/{sub_key}/corazalogs", get(webservice::rule_logs))
        .route("/webservice/{rule_key}/httpserver/logs", get(webservice::rule_httpserver_logs))
        .route("/webservice/{rule_key}/{sub_key}/files/{mount_index}", get(webservice::file_manager).post(webservice::file_manager).put(webservice::file_manager))
        .route("/webservice/{rule_key}/{sub_key}/updatefolder/upload", post(webservice::file_manager_upload))
        .route("/webservice/{rule_key}/{sub_key}/updatefolder/confirm", post(webservice::file_manager_upload_confirm))
        .route("/webservice/{rule_key}/{sub_key}/updatefolder/cancel/{temp_id}", delete(webservice::file_manager_upload_cancel))
        .route("/webservice/{rule_key}/{sub_key}/downloadfolder/{mount_index}", get(webservice::file_manager_download_folder))
        .route("/webservice/{rule_key}/{sub_key}/files/{mount_index}/archive", post(webservice::file_manager_archive))
        .route("/webservice/{rule_key}/{sub_key}", get(webservice::get_sub_rule).delete(webservice::delete_sub_rule))
        // ---- ddns ----
        .route("/ddns", get(modules::ddns_list).post(modules::ddns_upsert).put(modules::ddns_upsert).delete(modules::ddns_delete_body))
        .route("/ddnstasklist", get(modules::ddns_list).delete(modules::ddns_delete_body))
        .route("/ddns/task", get(modules::ddns_list).post(modules::ddns_upsert).put(modules::ddns_upsert).delete(modules::ddns_delete_body))
        .route("/ddns/task/{key}", get(modules::ddns_get).put(modules::ddns_upsert).delete(modules::ddns_delete))
        .route("/ddns/configure", get(modules::ddns_configure).put(modules::ddns_configure))
        .route("/ddns/credential-sources", get(modules::ddns_credentials))
        .route("/ddns/enable", get(modules::ddns_enable))
        .route("/ddns/expanded", get(modules::ddns_expanded))
        .route("/ddns/logs", get(modules::ddns_logs))
        .route("/ddns/manualSync/{key}", get(modules::ddns_manual_sync).post(modules::ddns_manual_sync))
        .route("/ddns/ip-source-test", post(modules::ddns_ip_test))
        .route("/ddns/ipv6-selection-test", post(modules::ddns_ip_test))
        .route("/ddns/getipfromcmdtest", get(modules::ddns_ip_test).post(modules::ddns_ip_test))
        .route("/ddns/ip-source-defaults", get(modules::ddns_ip_defaults).post(modules::ddns_ip_defaults))
        .route("/ddns/router-providers", get(modules::ddns_router_providers))
        .route("/ddns/router-ssh-host-key", get(modules::generic_ok).post(modules::generic_ok).put(modules::generic_ok).delete(modules::generic_ok))
        .route("/ddns/router-test", get(modules::ddns_ip_test).post(modules::ddns_ip_test))
        .route("/ddns/odhcpdclients", get(modules::ddns_odhcpd))
        .route("/ddns/webhooktest", get(modules::ddns_ip_test).post(modules::ddns_ip_test).put(modules::ddns_ip_test))
        .route("/ddns/taskorderadjustment", get(webservice::rule_order).put(webservice::rule_order))
        .route("/ddns/recordOrderadjustment/{key}", put(webservice::rule_order))
        // ---- ssl ----
        .route("/ssl", get(modules::ssl_list).post(modules::ssl_create).put(modules::ssl_update).delete(modules::ssl_delete_body))
        .route("/ssl/setting", get(modules::ssl_setting_get).put(modules::ssl_setting_put))
        .route("/ssl/generate", post(modules::ssl_generate))
        .route("/ssl/{key}", get(modules::ssl_get).put(modules::ssl_update_enable).delete(modules::ssl_delete))
        .route("/ssl/{key}/ip-check", post(modules::ssl_ip_check))
        .route("/ssl/{key}/acmecancel", delete(modules::ssl_acme_cancel).put(modules::ssl_acme_cancel))
        .route("/ssl/download", get(modules::ssl_download))
        .route("/ssl/flush", put(modules::ssl_flush))
        .route("/ssl/logs", get(modules::ssl_logs))
        .route("/ssl/lastlogs", get(modules::ssl_lastlogs))
        .route("/ssl/manualsync/{key}", get(modules::ssl_manual_sync).post(modules::ssl_manual_sync).put(modules::ssl_manual_sync))
        .route("/ssl/syncclients", get(modules::ssl_syncclients))
        .route("/ssl/credential-sources", get(modules::ssl_credentials))
        .route("/ssl/platform/capabilities", get(modules::platform_capabilities).post(modules::platform_capabilities))
        .route("/ssl/platform/certificates", get(modules::platform_certificates))
        .route("/ssl/ip-source/capabilities", get(modules::ssl_ip_source_capabilities).post(modules::ssl_ip_source_capabilities))
        .route("/ssl/ip-source/preview", get(modules::ssl_ip_source_preview).post(modules::ssl_ip_source_preview))
        .route("/ssl/sslorderadjustment", get(modules::generic_ok).put(modules::ssl_order_adjustment))
        .route("/ssl/{key}/platform-deploy", post(modules::platform_deploy))
        .route("/ssl/{key}/platform-deploy/{rid}", get(modules::platform_deploy_status))
        .route("/ssl/{key}/platform-deployment", get(modules::platform_deployment_get).put(modules::platform_deployment_put))
        .route("/ssl/client-auth", get(modules::ssl_client_auth).post(modules::ssl_client_auth).put(modules::ssl_client_auth).delete(modules::ssl_client_auth))
        .route("/ssl/client-auth/directory", get(modules::ssl_client_auth).post(modules::ssl_not_found))
        .route("/ssl/client-auth/change", get(modules::ssl_not_found).post(modules::ssl_client_auth_change))
        .route("/ssl/client-auth/record/{*rest}", get(modules::ssl_client_auth_record).post(modules::ssl_not_found))
        .route("/ssl/client-auth/{*rest}", get(modules::ssl_not_found).post(modules::ssl_not_found).put(modules::ssl_not_found).delete(modules::ssl_not_found))
        // ---- cron ----
        .route("/cron/list", get(cron::list).post(cron::list).put(cron::list).delete(cron::list))
        .route("/cron/groups", get(cron::groups).post(cron::groups).put(cron::groups).delete(cron::groups))
        .route("/cron/groups/collapsed", put(cron::group_collapsed))
        .route("/cron/groups/collapsed/states", get(cron::group_collapsed_states))
        .route("/cron/groups/taskcount", get(cron::group_taskcount))
        .route("/cron/groups/orderadjustment", put(cron::group_order))
        .route("/cron/taskgrouporderupdate", put(cron::task_group_order_update))
        .route("/cron/taskorderadjustment", put(cron::task_order_adjustment))
        .route("/cron/group-operation-catalog", post(cron::group_operation_catalog))
        .route("/cron/boot-status", get(cron::boot_status))
        .route("/cron/enable", get(cron::enable))
        .route("/cron/dojobs", get(cron::dojobs))
        .route("/cron/jobs/trigger", post(cron::jobs_trigger))
        .route("/cron/logs", get(cron::logs))
        .route("/cron/lastlogs", get(cron::lastlogs))
        .route("/cron/expressioncheck", get(cron::expressioncheck))
        .route("/cron/ipv6-selection-test", post(cron::ipv6_selection_test))
        .route("/cron/odhcpdclients", get(cron::odhcpdclients))
        // ---- ipfilter ----
        .route("/ipfliter/list", get(modules::ipfilter_list).post(modules::ipfilter_save).put(modules::ipfilter_save).delete(modules::ipfilter_delete_body))
        .route("/ipfliter/listlite", get(modules::ipfilter_list_lite))
        .route("/ipfliter/porttrapconf", get(modules::ipfilter_porttrapconf).put(modules::ipfilter_porttrapconf))
        .route("/ipfliter/autorecordipconf", get(modules::ipfilter_autorecord).put(modules::ipfilter_autorecord))
        .route("/ipfliter/list/{key}", get(modules::ipfilter_get).put(modules::ipfilter_save).delete(modules::ipfilter_delete))
        .route("/ipfliter/list/subrulelist/{key}", get(modules::ipfilter_sublist))
        .route("/ipfliter/list/{key}/subrulelist", get(modules::ipfilter_sublist).post(modules::ipfilter_save).delete(modules::ipfilter_delete))
        .route("/ipfliter/list/subrulelist/order", put(modules::generic_ok))
        .route("/ipfliter/rules/{key}", get(modules::ipfilter_get).put(modules::ipfilter_save).delete(modules::ipfilter_delete))
        .route("/ipfliter/rules", get(modules::ipfilter_list).post(modules::ipfilter_save).put(modules::ipfilter_save))
        .route("/ipfliter/collections/{key}", get(modules::ipfilter_get).put(modules::ipfilter_save).delete(modules::ipfilter_delete))
        .route("/ipfliter/collections", get(modules::ipfilter_list).post(modules::ipfilter_save))
        .route("/ipfliter/member-records/{key}", get(modules::ipfilter_members).post(modules::ipfilter_save).put(modules::ipfilter_save))
        .route("/ipfliter/member-records/{key}/summary", get(modules::ipfilter_member_summary))
        .route("/ipfliter/members/remove-exact", post(modules::ipfilter_member_remove).delete(modules::ipfilter_member_remove))
        .route("/ipfliter/bans", get(modules::ipfilter_bans).post(modules::ipfilter_ban).put(modules::ipfilter_ban).patch(modules::ipfilter_ban).delete(modules::ipfilter_ban_remove))
        .route("/ipfliter/bans/{key}", get(modules::ipfilter_bans).delete(modules::ipfilter_ban_remove))
        .route("/ipfliter/ban-history", get(modules::ipfilter_ban_history))
        .route("/ipfliter/ban-history/export", get(modules::ipfilter_ban_history))
        .route("/ipfliter/rule-log/{key}", get(modules::ipfilter_rule_log))
        .route("/ipfliter/rule-log", get(modules::ipfilter_rule_log))
        .route("/ipfliter/diagnose", get(modules::ipfilter_diagnose))
        .route("/ipfliter/portal/target", get(modules::ipfilter_portal).put(modules::generic_ok))
        .route("/ipfliter/porttrap/exact/{key}", get(modules::ipfilter_porttrap_items).delete(modules::ipfilter_porttrap_clear).patch(modules::ipfilter_porttrap_clear))
        .route("/ipfliter/porttrap/blockedips", get(modules::ipfilter_porttrap_items).delete(modules::ipfilter_porttrap_clear).post(modules::generic_ok))
        .route("/ipfliter/porttrap/blockedips/{key}", get(modules::ipfilter_porttrap_items).delete(modules::ipfilter_porttrap_clear))
        .route("/ipfliter/porttrap/blockedips/search", get(modules::ipfilter_porttrap_items))
        .route("/ipfliter/porttrap/blockedips/batch-delete", post(modules::ipfilter_porttrap_batch_delete))
        .route("/ipfliter/porttrap/blockedips/clear", post(modules::ipfilter_porttrap_clear))
        .route("/ipfliter/porttrap/blockedips/export", get(modules::ipfilter_porttrap_export).post(modules::ipfilter_porttrap_export))
        .route("/ipfliter/porttrap/blockedips/refresh-ipinfo", get(modules::generic_ok).post(modules::generic_ok))
        .route("/ipfliter/porttrap/logs", get(modules::module_logs))
        .route("/ipfliter/porttrap/stats", get(modules::ipfilter_porttrap_stats).put(modules::generic_ok))
        .route("/ipfliter/porttrap/stats/reset", get(modules::generic_ok).post(modules::generic_ok))
        // ---- portforward ----
        .route("/portforward", get(modules::portforward_list).post(modules::portforward_create).put(modules::portforward_update_body).delete(modules::portforward_delete_body))
        .route("/portforwards", get(modules::portforward_list))
        .route("/portforwards_lite", get(modules::portforward_list_lite))
        .route("/portforward/configure", get(modules::portforward_configure).put(modules::portforward_configure))
        .route("/portforward/enable", get(modules::portforward_enable))
        .route("/portforward/ruleorderadjustment", get(modules::stun_order_get).put(modules::portforward_order))
        .route("/portforward/{key}/logs", get(modules::portforward_logs))
        .route("/portforward/{key}", get(modules::portforward_get).put(modules::portforward_upsert).delete(modules::portforward_delete))
        // ---- stun ----
        .route("/stunrule", get(modules::stun_list).post(modules::stun_create).put(modules::stun_update_body).delete(modules::stun_delete_body))
        .route("/stun", get(modules::stun_root_legacy))
        .route("/stunrulelist", get(modules::stun_list).put(modules::generic_ok))
        .route("/stunrulelist_lite", get(modules::stun_list_lite))
        .route("/stun/configure", get(modules::stun_configure).put(modules::stun_configure))
        .route("/stun/results", get(modules::stun_results))
        .route("/stun/logs", get(modules::stun_logs))
        .route("/stun/enable", get(modules::stun_enable))
        .route("/stunrule/logs", get(modules::stun_rule_logs))
        .route("/stunrule/enable", get(modules::stun_enable).put(modules::stun_enable))
        .route("/stunrule/webhooktest", post(modules::stun_webhook_test))
        .route("/stunrule/{key}", get(modules::stun_get).put(modules::stun_upsert).delete(modules::stun_delete))
        .route("/stun/ruleorderadjustment", get(modules::stun_order_get).put(modules::stun_order))
        .route("/stun/{key}/logs", get(modules::stun_rule_logs_path))
        .route("/stun/{key}", get(modules::stun_get).put(modules::stun_upsert).delete(modules::stun_delete))
        // ---- security groups / third party auth ----
        .route("/security-groups", get(modules::sg_list).post(modules::sg_upsert).put(modules::sg_upsert).delete(modules::sg_delete_body))
        .route("/security-groups/lite", get(modules::sg_list))
        .route("/security-groups/users", get(modules::sg_users).post(modules::sg_user_upsert))
        .route("/security-groups/users/{key}", put(modules::sg_user_upsert).delete(modules::sg_user_delete))
        .route("/security-groups/users/{key}/mounts", put(modules::sg_user_upsert))
        .route("/security-groups/oauth-users", get(modules::sg_oauth_users).post(modules::sg_oauth_upsert_body))
        .route("/security-groups/oauth-users/{key}", put(modules::sg_oauth_upsert).delete(modules::sg_delete))
        .route("/security-groups/grants", get(modules::sg_grants).post(modules::sg_grant_upsert))
        .route("/security-groups/grants/{key}", delete(modules::sg_grant_delete))
        .route("/security-groups/grants/delete", post(modules::sg_grant_delete_body))
        .route("/security-groups/identity-catalog", get(modules::sg_identity_catalog))
        .route("/security-groups/identity-bindings/preview", post(modules::sg_identity_preview))
        .route("/security-groups/identity-bindings/apply", post(modules::sg_identity_preview))
        .route("/security-groups/{key}", put(modules::sg_upsert).delete(modules::sg_delete))
        .route("/thirdPartyAuthManager/list", get(modules::thirdparty_list).post(modules::thirdparty_upsert).put(modules::thirdparty_upsert).delete(modules::thirdparty_delete_body))
        .route("/thirdPartyAuthManager/config", get(modules::thirdparty_config).put(modules::thirdparty_config))
        .route("/thirdPartyAuthManager/logs", get(modules::module_logs))
        .route("/thirdPartyAuthManager/orderadjustment", put(modules::generic_ok))
        .route("/thirdPartyAuthManager/oidc-sync", post(modules::generic_ok))
        .route("/thirdPartyAuthManager/list/{key}", get(modules::module_get).put(modules::thirdparty_upsert).delete(modules::thirdparty_delete))
        // ---- message channels / eventcenter ----
        .route("/message-channels", get(modules::message_list).post(modules::message_upsert).put(modules::message_upsert).delete(modules::message_delete_body))
        .route("/message-channels/queue-settings", get(modules::message_queue_settings).put(modules::message_queue_settings))
        .route("/message-channels/queue-storage", get(modules::message_queue_storage).delete(modules::message_queue_clear))
        .route("/message-channels/queue-storage/cleanup", post(modules::message_queue_clear))
        .route("/message-channels/queue/waiting", get(modules::message_queue_storage))
        .route("/message-channels/native-templates/trial", post(modules::generic_ok))
        .route("/message-channels/channel-types", get(modules::message_channel_types))
        .route("/message-channels/{key}", get(modules::module_get).put(modules::message_upsert).delete(modules::message_delete))
        .route("/eventcenter", get(modules::eventcenter_state))
        .route("/eventcenter/config", get(modules::eventcenter_config).put(modules::eventcenter_config_save))
        .route("/eventcenter/overview", get(modules::eventcenter_overview))
        .route("/eventcenter/overview/recent-events", get(modules::eventcenter_recent_events))
        .route("/eventcenter/health", get(modules::eventcenter_health))
        .route("/eventcenter/event-specs", get(modules::eventcenter_specs))
        .route("/eventcenter/detector-specs", get(modules::eventcenter_specs))
        .route("/eventcenter/host-detectors", get(modules::eventcenter_fallback))
        .route("/eventcenter/processors", get(modules::eventcenter_fallback).put(modules::eventcenter_fallback))
        .route("/eventcenter/processors/{key}", get(modules::eventcenter_fallback).put(modules::eventcenter_fallback))
        .route("/eventcenter/storage/status", get(modules::eventcenter_fallback))
        .route("/eventcenter/events", get(modules::eventcenter_recent_events))
        .route("/eventcenter/automation-rules", get(modules::eventcenter_automation).post(modules::eventcenter_upsert).put(modules::eventcenter_upsert).delete(modules::eventcenter_delete))
        .route("/eventcenter/automation-objects", get(modules::eventcenter_objects))
        .route("/eventcenter/automation-attributes/samples", get(modules::eventcenter_samples))
        .route("/eventcenter/automation-executions", get(modules::eventcenter_executions))
        .route("/eventcenter/actions", get(modules::eventcenter_actions).post(modules::eventcenter_upsert))
        .route("/eventcenter/action-outbox", get(modules::eventcenter_outbox))
        .route("/eventcenter/delivery-push/test", post(modules::generic_ok))
        .route("/eventcenter/gateway-push", post(modules::generic_ok))
        .route("/eventcenter/module-actions/definitions", get(modules::eventcenter_definitions))
        .route("/eventcenter/module-actions/module-targets", get(modules::eventcenter_targets))
        .route("/eventcenter/storage/cleanup", post(modules::eventcenter_storage_cleanup))
        .route("/eventcenter/events/{key}", get(modules::eventcenter_event))
        .route("/eventcenter/events/{key}/action-executions", get(modules::eventcenter_fallback))
        .route("/eventcenter/events/cleanup-by-type", get(modules::eventcenter_fallback).post(modules::eventcenter_fallback))
        .route("/eventcenter/events/cleanup-by-type/preview", post(modules::eventcenter_fallback))
        .route("/eventcenter/incidents", get(modules::eventcenter_fallback))
        .route("/eventcenter/incidents/{key}", get(modules::eventcenter_fallback))
        .route("/eventcenter/incidents/{key}/action", post(modules::eventcenter_fallback))
        .route("/eventcenter/{*rest}", get(modules::eventcenter_fallback).post(modules::eventcenter_fallback).put(modules::eventcenter_fallback).delete(modules::eventcenter_fallback))
        // ---- storage / webterminal / webdav / ftp / wol / iconlib / ipdb / ingress / nativepasskey / luckyid / docker ----
        .route("/storagemanagement/list", get(modules::storage_list).post(modules::storage_upsert).put(modules::storage_upsert).delete(modules::storage_delete))
        .route("/storagemanagement/litelist", get(modules::storage_litelist))
        .route("/storagemanagement/enable", get(modules::storage_enable).put(modules::storage_enable).post(modules::storage_enable))
        .route("/storagemanagement/logs", get(modules::storage_logs))
        .route("/storagemanagement/lastlogs", get(modules::storage_lastlogs))
        .route("/storagemanagement/itemorderadjustment", get(modules::generic_list_ok).put(modules::storage_order).post(modules::storage_order))
        .route("/storagemanagement/aliyunpan_auth", get(modules::storage_aliyunpan_auth))
        .route("/storagemanagement/aliyunpan_auth_check/{key}", get(modules::storage_aliyunpan_auth_check))
        .route("/storagemanagement/aliyunpan_auth_check", get(modules::storage_aliyunpan_auth_check))
        .route("/storagemanagement/aliyunpan_auth_post/{key}", get(modules::storage_aliyunpan_auth_post))
        .route("/storagemanagement/mountlistcheck", post(modules::storage_mountlistcheck))
        .route("/storagemanagement/root/{key}/{op}", any(modules::storage_root_op))
        .route("/storagemanagement/roots/{key}/{op}", any(modules::storage_root_op))
        .route("/local-path-browser/list", get(modules::local_fs_list))
        .route("/local-path-browser/read", get(modules::local_fs_read))
        .route("/local-path-browser/stat", get(modules::local_fs_stat))
        .route("/local-path-browser/roots", get(modules::local_fs_roots))
        .route("/local-path-browser/info", get(modules::local_fs_info))
        .route("/local-path-browser/mkdir", post(modules::local_fs_mkdir))
        .route("/local-path-browser/rename", put(modules::local_fs_rename))
        .route("/local-path-browser/path", delete(modules::local_fs_delete))
        .route("/local-path-browser/write", post(modules::local_fs_write).put(modules::local_fs_write))
        .route("/local-path-browser/download", get(modules::local_fs_download))
        .route("/local-path-browser/copy", post(modules::local_fs_copy_move))
        .route("/local-path-browser/move", post(modules::local_fs_copy_move).put(modules::local_fs_copy_move))
        .route("/webterminal/config", any(webterminal::config))
        .route("/webterminal/connections", any(webterminal::connections))
        .route("/webterminal/connections/test", any(webterminal::connection_test))
        .route("/webterminal/connections/{key}", any(webterminal::connection_item))
        .route("/webterminal/connections/{key}/quickaccess", any(webterminal::connection_quickaccess))
        .route("/webterminal/connections/{key}/ssh-host-key", any(webterminal::connection_ssh_host_key))
        .route("/webterminal/connectionorderadjustment", any(webterminal::connection_order))
        .route("/webterminal/connect/{key}", any(webterminal::connect_ws))
        .route("/webterminal/attach/{key}", any(webterminal::attach_ws))
        .route("/webterminal/sessions", any(webterminal::sessions))
        .route("/webterminal/sessions/{key}", any(webterminal::session_item))
        .route("/webterminal/sessions/{key}/remark", any(webterminal::session_remark))
        .route("/webterminal/sessions/{key}/stats", any(webterminal::session_stats))
        .route("/webterminal/shells", any(webterminal::shells))
        .route("/webterminal/splitlayout", any(webterminal::split_layout))
        .route("/webterminal/globalshortcuts", any(webterminal::global_shortcuts))
        .route("/webterminal/logs", any(webterminal::logs))
        .route("/webterminal/filebrowser/{key}/support", any(webterminal::filebrowser_support))
        .route("/webterminal/sftp/{key}/search", any(webterminal::sftp_search_ws))
        .route("/webterminal/sftp/{key}/download.withoutcompression", any(webterminal::sftp_download))
        .route("/webterminal/sftp/{key}/{op}", any(webterminal::sftp_op))
        .route("/webterminal/sftp", any(webterminal::sftp_root))
        .route("/webterminal", any(webterminal::sftp_root))
        .route("/webdav/configure", get(modules::webdav_configure).put(modules::webdav_configure).post(modules::webdav_configure))
        .route("/webdav/status", get(modules::webdav_status))
        .route("/webdav/logs", get(modules::webdav_logs))
        .route("/ftpserver/configure", get(crate::ftp::api_configure).put(crate::ftp::api_configure).post(crate::ftp::api_configure))
        .route("/ftpserver/status", get(crate::ftp::api_status))
        .route("/ftpserver/logs", get(crate::ftp::api_logs))
        .route("/wol/devices", get(modules::wol_devices))
        .route("/wol/devices_lite", get(modules::wol_devices_lite))
        .route("/wol/device", get(modules::wol_device_get).post(modules::wol_device_add).put(modules::wol_device_update).delete(modules::wol_device_delete))
        .route("/wol/device/wakeup", get(modules::wol_wakeup).post(modules::wol_wakeup))
        .route("/wol/device/shutdown", get(modules::wol_shutdown).post(modules::wol_shutdown))
        .route("/wol/deviceorderadjustment", put(modules::wol_device_order))
        .route("/wol/groups", get(modules::wol_groups_get).post(modules::wol_groups_save).put(modules::wol_groups_save))
        .route("/wol/group/collapsed", patch(modules::wol_group_collapsed).put(modules::wol_group_collapsed))
        .route("/wol/layout", get(modules::wol_management).put(modules::wol_layout_save).patch(modules::wol_layout_save))
        .route("/wol/client/state", get(modules::wol_client_state))
        .route("/wol/management", get(modules::wol_management).post(modules::generic_ok))
        .route("/wol/service", get(modules::wol_service_empty_get))
        .route("/wol/service/configure", get(modules::wol_service).put(modules::wol_service).post(modules::wol_service))
        .route("/wol/service/getipv4interface", get(modules::wol_ipv4interfaces))
        .route("/wol/ssh/connection", get(modules::generic_ok).post(modules::wol_ssh_connection_put).put(modules::wol_ssh_connection_put).delete(modules::wol_ssh_connection_delete))
        .route("/wol/ssh/connection/test", post(modules::wol_ssh_test))
        .route("/wol/ssh/test", post(modules::wol_ssh_test))
        .route("/wol/logs", get(modules::wol_logs))
        .route("/wol/lastlogs", get(modules::wol_lastlogs))
        .route("/wol/webhooktest", post(modules::wol_webhook_test))
        .route("/wol/quickcontrol", any(modules::wol_quickcontrol))
        .route("/wol/quickcontrol/{*rest}", any(modules::wol_quickcontrol))
        .route("/iconlib/sources", get(iconlib::icon_sources_list).post(iconlib::icon_sources_post).put(iconlib::icon_sources_put))
        .route("/iconlib/sources/{key}", delete(iconlib::icon_source_delete))
        .route("/iconlib/sources/{key}/enable/{enabled}", get(iconlib::icon_source_enable))
        .route("/iconlib/browse", get(iconlib::icon_browse))
        .route("/iconlib/icon", get(iconlib::icon_proxy))
        .route("/iconlib/logs", get(iconlib::icon_logs))
        .route("/ipdb/items", get(modules::ipdb_items).post(modules::ipdb_upsert).put(modules::ipdb_upsert).delete(modules::ipdb_delete))
        .route("/ipdb/item", get(modules::ipdb_items).post(modules::ipdb_upsert).put(modules::ipdb_upsert).delete(modules::ipdb_delete))
        .route("/ipdb/item/{key}", get(modules::ipdb_get).put(modules::ipdb_upsert).delete(modules::ipdb_delete))
        .route("/ipdb/configure", get(modules::ipdb_configure).put(modules::ipdb_configure))
        .route("/ipdb/query", get(modules::ipdb_query).post(modules::ipdb_query))
        .route("/ipdb/logs", get(modules::module_logs))
        .route("/ipdb/avalidDBFiles", get(modules::generic_list_ok))
        .route("/ipdb/dbfile", get(modules::generic_ok).delete(modules::generic_ok))
        .route("/ipdb/download", post(modules::generic_ok))
        .route("/ipdb/download-tasks", get(modules::generic_list_ok).post(modules::generic_ok).delete(modules::generic_ok))
        .route("/ipdb/download-tasks/{key}", get(modules::generic_ok).post(modules::generic_ok).delete(modules::generic_ok))
        .route("/ipdb/download-tasks/stream", get(modules::generic_ok))
        .route("/ipdb/instanceorderadjustment", get(modules::generic_list_ok).put(webservice::rule_order))
        .route("/ipdb/update-check", get(modules::generic_ok).post(modules::generic_ok))
        .route("/ipdb/update-runs", get(modules::generic_list_ok).post(modules::generic_ok).delete(modules::generic_ok))
        .route("/ipdb/update-runs/{key}", get(modules::generic_ok))
        .route("/ipdb/update-policy/{key}", get(modules::generic_ok).put(modules::generic_ok).post(modules::generic_ok))
        .route("/ipdb/update-source/{key}", get(modules::generic_ok).put(modules::generic_ok).post(modules::generic_ok))
        .route("/ipdb/update/{key}", post(modules::generic_ok).put(modules::generic_ok))
        .route("/ingress-protection/config", get(modules::ingress_config).put(modules::ingress_config))
        .route("/ingress-protection/capabilities", get(modules::ingress_capabilities))
        .route("/ingress-protection/runtime", get(modules::ingress_runtime))
        .route("/ingress-protection/blocks", get(modules::ingress_blocks).post(modules::ingress_blocks))
        .route("/ingress-protection/blocks/unblock", post(modules::ingress_unblock))
        .route("/ingress-protection/connections", get(modules::ingress_connections))
        .route("/ingress-protection/connections/{key}", get(modules::ingress_connections).delete(modules::ingress_close))
        .route("/ingress-protection/endpoints/close", post(modules::ingress_close))
        .route("/ingress-protection/ip-groups/close", post(modules::ingress_close))
        .route("/ingress-protection/history", get(modules::ingress_history).delete(modules::ingress_history_clear))
        .route("/ingress-protection/history/clear", post(modules::ingress_history_clear))
        .route("/ingress-protection/exemptions/preview", post(modules::generic_ok))
        .route("/ingress-protection/manifests", get(modules::generic_ok))
        .route("/ingress-protection/recent-decisions/{key}", get(modules::ingress_history))
        .route("/ingress-protection/udp-sessions", get(modules::ingress_udp_sessions))
        .route("/ingress-protection/udp-sessions/{key}", get(modules::ingress_udp_sessions))
        .route("/lightpanel/{*rest}", get(modules::lightpanel_fallback).post(modules::lightpanel_fallback).put(modules::lightpanel_fallback).delete(modules::lightpanel_fallback))
        .route("/nativepasskey/state", get(modules::nativepasskey_state))
        .route("/nativepasskey/config", get(modules::nativepasskey_config).put(modules::nativepasskey_config))
        .route("/nativepasskey/entries", get(modules::nativepasskey_entries).post(modules::nativepasskey_upsert).put(modules::nativepasskey_upsert))
        .route("/nativepasskey/entries/domains", post(modules::nativepasskey_upsert).put(modules::nativepasskey_upsert))
        .route("/nativepasskey/entries/{key}", get(modules::generic_ok).put(modules::nativepasskey_upsert).delete(modules::nativepasskey_delete))
        .route("/nativepasskey/logs", get(modules::module_logs))
        .route("/nativepasskey/users", get(modules::nativepasskey_users).post(modules::nativepasskey_upsert))
        .route("/nativepasskey/users/{key}", post(modules::nativepasskey_upsert).put(modules::nativepasskey_upsert).delete(modules::nativepasskey_delete))
        .route("/nativepasskey/users/{key}/enrollment-links", post(modules::nativepasskey_upsert))
        .route("/nativepasskey/enrollment-links/{key}", get(modules::nativepasskey_entries).delete(modules::nativepasskey_delete))
        .route("/nativepasskey/enrollment-links/{key}/status", get(modules::generic_ok).post(modules::generic_ok))
        .route("/nativepasskey/users/{key}/credentials/{rid}", put(modules::nativepasskey_upsert).delete(modules::nativepasskey_delete))
        .route("/nativepasskey/transfer/export", post(modules::nativepasskey_export))
        .route("/nativepasskey/transfer/preview", post(modules::nativepasskey_export))
        .route("/nativepasskey/transfer/import", post(modules::nativepasskey_export))
        .route("/nativepasskey/bridge/check", get(modules::passkey_bridge).post(modules::passkey_bridge))
        .route("/luckyid", get(modules::luckyid_state).post(modules::generic_ok).put(modules::luckyid_state).delete(modules::generic_ok))
        .route("/luckyid/state", get(modules::luckyid_state).post(modules::luckyid_state).put(modules::luckyid_state).delete(modules::generic_ok))
        .route("/luckyid/login-bans", get(modules::luckyid_bans).delete(modules::luckyid_bans))
        // docker module (API-compatible surface)
        .route("/docker/config", get(modules::docker_config).put(modules::docker_config))
        .route("/docker/summary", get(modules::docker_summary))
        .route("/docker/info", get(modules::docker_info))
        .route("/docker/version", get(modules::docker_info))
        .route("/docker/system-info", get(modules::docker_info))
        .route("/docker/disk-usage", get(modules::docker_disk_usage))
        .route("/docker/containers", get(modules::docker_containers))
        .route("/docker/containers/stats-cached", get(modules::docker_stats_cached))
        .route("/docker/stats-cached", get(modules::docker_stats_cached))
        .route("/docker/containers/group", get(modules::generic_ok).post(modules::generic_ok))
        .route("/docker/containers/sort-config", get(modules::generic_ok).put(modules::generic_ok))
        .route("/docker/containers/sort/{kind}", get(modules::generic_ok).put(modules::generic_ok))
        .route("/docker/containers/{key}", get(modules::docker_container_get))
        .route("/docker/containers/{key}/{action}", get(modules::docker_container_action).post(modules::docker_container_action).delete(modules::docker_container_action))
        .route("/docker/images", get(modules::docker_images))
        .route("/docker/images/pull", post(modules::docker_image_pull))
        .route("/docker/images/{key}", get(modules::docker_image_get).delete(modules::docker_image_action))
        .route("/docker/images/{key}/{action}", get(modules::docker_image_get).post(modules::docker_image_action).delete(modules::docker_image_action))
        .route("/docker/networks", get(modules::docker_networks))
        .route("/docker/networks/create", post(modules::docker_network_create))
        .route("/docker/networks/{key}", get(modules::docker_network_get).delete(modules::docker_network_delete))
        .route("/docker/networks/{key}/{action}", delete(modules::docker_network_action))
        .route("/docker/volumes", get(modules::docker_volumes))
        .route("/docker/volumes/create", post(modules::docker_volume_create))
        .route("/docker/volumes/{key}", get(modules::docker_volume_get).delete(modules::docker_volume_delete))
        .route("/docker/volumes/{key}/{action}", delete(modules::docker_volume_action))
        .route("/docker/container-groups", get(modules::docker_groups))
        .route("/docker/container-groups/collapsed", get(modules::generic_list_ok))
        .route("/docker/container-groups/collapsed/states", get(modules::generic_list_ok))
        .route("/docker/container-groups/count", get(modules::docker_groups))
        .route("/docker/labels", get(modules::docker_labels))
        .route("/docker/labels/{key}/containers", get(modules::docker_containers))
        .route("/docker/registry/mirrors", get(modules::docker_registry_mirrors).put(modules::docker_registry_mirrors))
        .route("/docker/registry/credentials", get(modules::docker_registry_credentials).post(modules::docker_registry_credentials).delete(modules::docker_registry_credentials))
        .route("/docker/registry/credentials/check", post(modules::generic_ok))
        .route("/docker/compose/projects", get(modules::docker_compose_projects))
        .route("/docker/compose/config", get(modules::generic_ok))
        .route("/docker/compose/discover", get(modules::generic_list_ok))
        .route("/docker/compose/containers-for-cron", get(modules::generic_list_ok))
        .route("/docker/compose/{key}/ps", get(modules::generic_list_ok))
        .route("/docker/compose/{key}/logs", get(modules::generic_ok))
        .route("/docker/compose/{key}/{action}", post(modules::docker_compose_action))
        .route("/docker/compose/{action}", post(modules::docker_compose_action))
        .route("/docker/tasks", get(modules::generic_list_ok))
        .route("/docker/tasks/{key}", get(modules::generic_ok))
        .route("/docker/tasks/image-pull/active", get(modules::generic_ok))
        .route("/docker/logs", get(modules::docker_logs))
        .route("/docker/nodes", get(modules::generic_list_ok))
        .route("/docker/nodes/{key}", get(modules::generic_ok))
        .route("/docker/node", get(modules::generic_ok))
        .route("/docker/runtime/reconnect", post(modules::generic_ok))
        .route("/docker/self-container", get(modules::generic_ok))
        .route("/docker/settings/paths/list", get(modules::generic_list_ok))
        .route("/docker/settings/paths/roots", get(modules::generic_list_ok))
        .route("/docker/monitor/status", get(modules::generic_ok))
        .route("/docker/monitor/diagnostics", get(modules::generic_ok))
        .route("/docker/prune", post(modules::generic_ok))
        .route("/docker/scheduled/{key}", get(modules::generic_list_ok).post(modules::generic_ok))
        .route("/docker/{*rest}", get(modules::docker_fallback).post(modules::docker_fallback).put(modules::docker_fallback).delete(modules::docker_fallback))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api = api_router();
    let st = state.clone();
    Router::new()
        .route("/", get(|| async { axum::response::Redirect::to("/lucky/") }))
        .route("/lucky", get(|| async { axum::response::Redirect::to("/lucky/") }))
        .route("/lucky/", get(index_html))
        // Official Lucky v3.10.0 Vue console (extracted from the official binary) as an
        // opt-in compatibility UI; /lucky/ keeps serving the Rust/Yew WASM console.
        .route("/lucky/official", get(official_html))
        .route("/lucky/official/", get(official_html))
        .route("/lucky/official/{*rest}", get(official_html))
        .route("/lucky/static/{*path}", get(static_asset))
        .route("/lucky/logo.svg", get(static_root_asset))
        .route("/lucky/manifest.webmanifest", get(static_manifest))
        .route("/lucky/sw.js", get(static_sw))
        .route("/frontendcontroll", get(luckypanel::frontend_control_get).put(luckypanel::frontend_control_save).post(luckypanel::frontend_control_save))
        .route("/lucky/frontendcontroll", get(luckypanel::frontend_control_get).put(luckypanel::frontend_control_save).post(luckypanel::frontend_control_save))
        .route("/lucky/officialwebsiteaddresslist", get(system::official_website_list))
        .route("/version", get(system::version))
        .route("/lucky/version", get(system::version))
        .route("/LoginPageConfig", get(system::login_page_config))
        .route("/lucky/LoginPageConfig", get(system::login_page_config))
        .route("/.well-known/acme-challenge/{token}", get(acme_challenge_http))
        .nest("/lucky/api", api)
        .nest("/api", api_router())
        .fallback(spa_fallback)
        .layer(axum::middleware::from_fn_with_state(st, auth_middleware))
        .layer(CompressionLayer::new())
        .with_state(state)
}

async fn index_html(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("index.html"), true).await
}

async fn official_html(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("official.html"), true).await
}

async fn spa_fallback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/lucky/api/") || path.starts_with("/api/") || path == "/lucky/api" || path == "/api" {
        return (StatusCode::NOT_FOUND, "Are you ok？").into_response();
    }
    if req.method() == Method::GET && path.starts_with("/lucky/official") {
        serve_cached_file(&state, state.web_dir.join("official.html"), true).await
    } else if req.method() == Method::GET && path.starts_with("/lucky/") {
        serve_cached_file(&state, state.web_dir.join("index.html"), true).await
    } else {
        (StatusCode::NOT_FOUND, "Are you ok？").into_response()
    }
}

async fn acme_challenge_http(State(state): State<Arc<AppState>>, axum::extract::Path(token): axum::extract::Path<String>) -> Response {
    match state.ssl.acme_challenge(&token) {
        Some(body) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response(),
        None => (StatusCode::NOT_FOUND, "Are you ok？").into_response(),
    }
}

async fn static_root_asset(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("logo.svg"), false).await
}

async fn static_manifest(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("manifest.webmanifest"), false).await
}

async fn static_sw(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("sw.js"), false).await
}

async fn static_asset(State(state): State<Arc<AppState>>, axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let decoded = percent_encoding::percent_decode_str(&path).decode_utf8_lossy();
    let normalized = crate::util::normalize_path(&format!("/{decoded}"));
    let full = state.web_dir.join("static").join(normalized.trim_start_matches('/'));
    if !full.starts_with(state.web_dir.join("static")) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    let no_cache = normalized.starts_with("/wasm/");
    serve_cached_file(&state, full, no_cache).await
}

pub async fn serve_cached_file(state: &Arc<AppState>, path: PathBuf, no_cache: bool) -> Response {
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) if m.is_file() => m,
        _ => return (StatusCode::NOT_FOUND, "Are you ok？").into_response(),
    };
    let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
    if let Some(cached) = state.assets.get(&path) {
        if cached.modified == modified {
            let data = cached.data.clone();
            let ct = cached.content_type.clone();
            drop(cached);
            return build_asset_response(data, &ct, no_cache, modified);
        }
    }
    let data = match tokio::fs::read(&path).await {
        Ok(d) => Bytes::from(d),
        Err(_) => return (StatusCode::NOT_FOUND, "Are you ok？").into_response(),
    };
    let content_type = mime_guess::from_path(&path).first_or_octet_stream().to_string();
    state.assets.insert(path, CachedAsset { modified, data: data.clone(), content_type: content_type.clone() });
    build_asset_response(data, &content_type, no_cache, modified)
}

fn build_asset_response(data: Bytes, content_type: &str, no_cache: bool, modified: std::time::SystemTime) -> Response {
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, data.len().to_string())
        .body(Body::from(data))
        .unwrap();
    if no_cache {
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache, no-store, must-revalidate"));
    } else {
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    }
    if let Ok(d) = modified.duration_since(UNIX_EPOCH) {
        if let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(UNIX_EPOCH + d)) {
            resp.headers_mut().insert(header::LAST_MODIFIED, v);
        }
    }
    resp
}

fn is_public_path(path: &str) -> bool {
    if !path.contains("/api/") {
        return true;
    }
    let p = path.strip_prefix("/lucky").unwrap_or(path);
    p == "/api/login/challenge"
        || p == "/api/login"
        || p == "/api/logout"
        || p.starts_with("/api/oauth/status")
        || p.starts_with("/api/oauth/login")
        || p.starts_with("/api/oauth/tmpcode")
        || p.starts_with("/api/oauth/userinfo")
        || p.starts_with("/api/account-recovery/")
        || p.starts_with("/api/nativepasskey/bridge/check")
        || p.starts_with("/api/login/passkey/")
        || p == "/api/temp-access-tickets"
}

fn plain_404_ok_response() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}

pub async fn auth_middleware(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    {
        let p = path.strip_prefix("/lucky").unwrap_or(&path);
        let allowed: Option<bool> = if p == "/api/about-content" {
            Some(method == Method::GET || method == Method::PUT)
        } else if p == "/api/backgrounds" {
            Some(method == Method::GET || method == Method::POST)
        } else if p.starts_with("/api/backgrounds/") {
            Some(method == Method::GET || method == Method::DELETE)
        } else if p == "/api/webservice/lightpanel/configtemplate" || p == "/api/webservice/luckypanel/navigation-intent" || p == "/api/loginappearance/preview" {
            Some(method == Method::POST)
        } else if p == "/api/frontend-preferences" {
            Some(method == Method::PUT)
        } else if p == "/api/frontend-preferences/directory-pins" {
            Some(method == Method::GET || method == Method::PATCH)
        } else if p == "/api/webservice/message-callback-channels" {
            Some(method == Method::GET)
        } else if p.starts_with("/api/cron/") || p == "/api/cron" {
            let allowed = match p {
                "/api/cron/list" | "/api/cron/groups" => {
                    method == Method::GET || method == Method::POST || method == Method::PUT || method == Method::DELETE
                }
                "/api/cron/dojobs" | "/api/cron/enable" | "/api/cron/expressioncheck"
                | "/api/cron/logs" | "/api/cron/lastlogs" | "/api/cron/boot-status"
                | "/api/cron/odhcpdclients" | "/api/cron/groups/taskcount"
                | "/api/cron/groups/collapsed/states" => method == Method::GET,
                "/api/cron/groups/collapsed" | "/api/cron/groups/orderadjustment"
                | "/api/cron/taskgrouporderupdate" | "/api/cron/taskorderadjustment" => method == Method::PUT,
                "/api/cron/jobs/trigger" | "/api/cron/group-operation-catalog"
                | "/api/cron/ipv6-selection-test" => method == Method::POST,
                _ => true,
            };
            Some(allowed)
        } else {
            None
        };
        if matches!(allowed, Some(false)) {
            return plain_404_ok_response();
        }
    }
    if method == Method::OPTIONS {
        let mut resp = Response::builder().status(StatusCode::NO_CONTENT).body(Body::empty()).unwrap();
        add_cors(&state, req.headers(), resp.headers_mut());
        return resp;
    }
    let mut authorized = is_public_path(&path);
    let mut open_token_error = false;
    {
        let p = path.strip_prefix("/lucky").unwrap_or(&path);
        let single_after = |prefix: &str| -> bool {
            p.strip_prefix(prefix)
                .map(|rest| !rest.is_empty() && !rest.contains('/'))
                .unwrap_or(false)
        };
        let is_connect = single_after("/api/webterminal/connect/");
        let is_attach = single_after("/api/webterminal/attach/");
        let sftp_rest = p.strip_prefix("/api/webterminal/sftp/");
        let is_search = sftp_rest
            .and_then(|r| r.strip_suffix("/search"))
            .map(|mid| !mid.is_empty() && !mid.contains('/'))
            .unwrap_or(false);
        let is_download = sftp_rest
            .and_then(|r| r.strip_suffix("/download.withoutcompression"))
            .map(|mid| !mid.is_empty() && !mid.contains('/'))
            .unwrap_or(false);
        if method == Method::GET && (is_connect || is_attach || is_search || is_download) {
            let ticket = q(req.uri(), "Lucky-Temp-Access-Ticket").unwrap_or_default();
            if is_connect || is_attach || is_search {
                if ticket.is_empty() || !state.auth.consume_temp_ticket(&ticket, p, "GET") {
                    let mut resp = (StatusCode::OK, Json(json!({"ret": -1, "msg": "login invalid"}))).into_response();
                    add_cors(&state, req.headers(), resp.headers_mut());
                    return resp;
                }
                authorized = true;
            } else if !ticket.is_empty() {
                if !state.auth.consume_temp_ticket(&ticket, p, "GET") {
                    let mut resp = (StatusCode::OK, Json(json!({"ret": -1, "msg": "login invalid"}))).into_response();
                    add_cors(&state, req.headers(), resp.headers_mut());
                    return resp;
                }
                authorized = true;
            }
        }
    }
    if !authorized {
        let from_query = q(req.uri(), "openToken");
        let from_header = req.headers().get("openToken").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let provided = from_header.or(from_query);
        if let Some(p) = provided {
            if let Some(expected) = state.config.snapshot().open_token() {
                if !expected.is_empty() && p == expected {
                    authorized = true;
                } else {
                    open_token_error = true;
                }
            } else if !p.is_empty() {
                open_token_error = true;
            }
        }
    }
    if !authorized {
        let token = req
            .headers()
            .get("Lucky-Admin-Token")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .or_else(|| q(req.uri(), "Lucky-Admin-Token"))
            .or_else(|| {
                req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()).and_then(|c| {
                    c.split(';').find_map(|part| {
                        let (k, v) = part.trim().split_once('=')?;
                        if k == "Lucky-Admin-Token" || k == "lucky_admin_token" { Some(v.to_string()) } else { None }
                    })
                })
            });
        if let Some(t) = token {
            if state.auth.validate_session(&t).is_some() {
                authorized = true;
            }
        }
        if !authorized {
            let ticket = req
                .headers()
                .get("Lucky-Temp-Access-Ticket")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
                .or_else(|| q(req.uri(), "Lucky-Temp-Access-Ticket"));
            if let Some(t) = ticket {
                let p_norm = path.strip_prefix("/lucky").unwrap_or(&path);
                if state.auth.consume_temp_ticket(&t, p_norm, method.as_str()) {
                    authorized = true;
                }
            }
        }
    }
    if !authorized && path.contains("/api/") {
        let (status, body) = if open_token_error {
            (StatusCode::FORBIDDEN, json!({"ret": -1, "msg": "OpenToken error"}))
        } else {
            (StatusCode::OK, json!({"ret": -1, "msg": "login invalid"}))
        };
        let mut resp = (status, Json(body)).into_response();
        add_cors(&state, req.headers(), resp.headers_mut());
        return resp;
    }
    let origin = req.headers().get(header::ORIGIN).cloned();
    let mut resp = next.run(req).await;
    if let Some(o) = origin.as_ref() {
        add_cors_origin(&state, Some(o), resp.headers_mut());
    }
    resp
}

fn add_cors(_state: &Arc<AppState>, _headers: &axum::http::HeaderMap, resp: &mut axum::http::HeaderMap) {
    resp.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"));
    resp.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Content-Type, openToken, Lucky-Admin-Token, Lucky-Temp-Access-Ticket, Lucky-Login-Session, Authorization"));
    resp.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
}

fn add_cors_origin(state: &Arc<AppState>, origin: Option<&HeaderValue>, resp: &mut axum::http::HeaderMap) {
    let cfg = state.config.snapshot();
    let disable_all = cfg.base().get("DisableAllowAllOrigins").and_then(|v| v.as_bool()).unwrap_or(true);
    let allowed = match origin.and_then(|o| o.to_str().ok()) {
        Some(o) if !disable_all => Some(o.to_string()),
        Some(o) => {
            let list = cfg.base().get("OriginsList").and_then(|v| v.as_str()).unwrap_or("");
            if list.lines().any(|l| l.trim() == o) { Some(o.to_string()) } else { None }
        }
        None => None,
    };
    if let Some(o) = allowed {
        if let Ok(hv) = HeaderValue::from_str(&o) {
            resp.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
        }
        resp.insert(header::VARY, HeaderValue::from_static("Origin"));
        resp.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"));
        resp.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Content-Type, openToken, Lucky-Admin-Token, Lucky-Temp-Access-Ticket, Lucky-Login-Session, Authorization"));
    }
}
