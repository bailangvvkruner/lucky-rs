pub mod compat;
pub mod cron;
pub mod ddns;
pub mod iconlib;
pub mod ipfilter;
pub mod logscenter;
pub mod luckypanel;
pub mod luckypanel_lp;
pub mod messagechannels;
pub mod eventcenter;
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
        .route("/logout", get(system::logout).post(system::logout).put(system::logout))
        .route("/login/passkey/begin", post(crate::nativepasskey::passkey_login_begin).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/login/passkey/finish", post(crate::nativepasskey::passkey_login_finish).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/passkey/availability", get(crate::nativepasskey::passkey_availability).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/passkey/login/begin", post(crate::nativepasskey::passkey_bridge_login_begin).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/passkey/login/finish", post(crate::nativepasskey::passkey_bridge_login_finish).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/temp-access-tickets", post(system::issue_temp_ticket))
        .route("/baseconfigure", get(system::get_baseconfigure).put(system::put_baseconfigure).post(system::put_baseconfigure))
        .route("/baseconfigure/resource-usage", get(system::resource_usage))
        .route("/netinterfaces", get(system::netinterfaces).put(modules::generic_ok))
        .route("/ipregtest", get(compat::ipregtest))
        .route("/ntp/sync", post(compat::ntp_sync))
        .route("/password/verify", put(compat::password_verify))
        .route("/twofapassword", get(compat::twofa_password))
        .route("/2fa/setting", get(system::twofa_setting).put(compat::twofa_setting))
        .route("/modules/list", get(system::modules_list))
        .route("/modules/hidden", put(compat::modules_hidden))
        .route("/modules/reset-config", post(compat::modules_reset_config))
        .route("/modules/{key}/maintenance", get(compat::module_maintenance))
        .route("/modules/{key}/backup", get(compat::module_backup))
        .route("/modules/{key}/restore", get(compat::module_restore).post(compat::module_restore))
        .route("/modules/{key}/reset", post(compat::module_reset))
        .route("/modules/{key}/2fa/status", get(compat::module_2fa_status))
        .route("/modules/{key}/2fa/config", get(compat::module_2fa_config).put(compat::module_2fa_config).post(compat::module_2fa_config))
        .route("/modules/{key}/verify2fa", post(compat::module_verify_2fa))
        .route("/status", get(system::status))
        .route("/status/module-overview", get(system::module_overview))
        .route("/status/storage-capacity", get(system::storage_capacity))
        .route("/status/host-overview", get(system::host_overview))
        .route("/status/host-connections", get(system::host_connections))
        .route("/status/host-processes", get(system::host_processes))
        .route("/status/host-process-kill", get(system::host_process_kill).post(system::host_process_kill))
        .route("/status/history/process-kill", post(system::host_process_kill))
        .route("/status/history/meta", get(system::history_meta))
        .route("/status/history", get(system::history))
        .route("/status/history/clear", get(system::history_clear).post(system::history_clear))
        .route("/status/history/process-ranks", get(system::history_process_ranks))
        .route("/status/ws", get(system::status_ws))
        .route("/logs", get(system::logs).post(system::logs))
        .route("/configure", get(system::configure_export).post(compat::configure_import))
        .route("/getfilebase64", get(system::getfilebase64).post(compat::getfilebase64_post))
        .route("/restoreconfigureconfirm", get(compat::restore_configure_confirm))
        .route("/reboot_program", get(system::reboot_program))
        .route("/lucky/service", put(compat::lucky_service))
        .route("/execgc", get(compat::execgc))
        .route("/global-variables/catalog", get(compat::global_variables_catalog))
        .route("/v2l", post(compat::v2l))
        .route("/statusHistory", get(compat::status_history_legacy))
        .route("/status/history/config", put(compat::status_history_config))
        .route("/ip-allowlist", get(compat::ip_allowlist_list))
        .route("/ip-allowlist/file", get(compat::ip_allowlist_file).put(compat::ip_allowlist_file))
        .route("/modules/more-features", put(compat::modules_more_features))
        .route("/natdetect/ws", get(compat::natdetect_ws))
        .route("/firewall/capabilities", any(compat::firewall_unsupported))
        .route("/firewall/demands", any(compat::firewall_unsupported))
        .route("/firewall/{*rest}", any(compat::firewall_unsupported))
        .route("/update/status", get(compat::update_status_get).put(system::update_status))
        .route("/update", post(compat::update_upload))
        .route("/update/cancel", get(compat::update_cancel))
        .route("/update/comfire", put(compat::update_comfire))
        .route("/update/download", get(system::update_status).post(compat::update_download))
        .route("/update/task", get(compat::update_task_get).post(system::update_status))
        .route("/update/task/{key}", get(system::update_status).post(system::update_status).delete(compat::update_task_delete))
        .route("/update/online/catalog", get(system::update_status).post(compat::update_online_probe))
        .route("/update/online/probe", get(system::update_status).post(compat::update_online_probe))
        .route("/update/online/readme", get(system::update_status).post(compat::update_online_probe).delete(system::update_status))
        .route("/update/online/sources", get(compat::update_online_sources).post(compat::update_online_probe))
        .route("/update/storage", get(compat::update_storage))
        .route("/about-content", get(luckypanel::about_content_get).put(luckypanel::about_content_put))
        .route("/backgrounds", get(luckypanel::backgrounds_get).post(luckypanel::backgrounds_upload))
        .route("/backgrounds/{key}", get(luckypanel::background_get).delete(luckypanel::background_delete))
        .route("/frontend-preferences", put(luckypanel::frontend_preferences_put))
        .route("/frontend-preferences/directory-pins", get(luckypanel::directory_pins_get).patch(luckypanel::directory_pins_patch))
        .route("/loginappearance/preview", post(luckypanel::loginappearance_preview))
        .route("/clientidentity/settings", get(system::clientidentity).put(system::clientidentity))
        .route("/clientidentity/preview", post(system::clientidentity_preview))
        .route("/oauth/status", any(crate::thirdparty::oauth_dispatch))
        .route("/oauth/login", any(crate::thirdparty::oauth_dispatch))
        .route("/oauth/tmpcode", any(crate::thirdparty::oauth_dispatch))
        .route("/oauth/userinfo", any(crate::thirdparty::oauth_dispatch))
        .route("/oauth/callback", any(crate::thirdparty::oauth_dispatch))
        .route("/oauth/providers", any(crate::thirdparty::oauth_dispatch))
        .route("/account-recovery/request", any(compat::account_recovery_method))
        .route("/account-recovery/status", any(compat::account_recovery_method))
        .route("/account-recovery/complete", any(compat::account_recovery_method))
        .route("/firewall/status", get(system::firewall_status))
        .route("/firewall/detect", get(system::firewall_status).post(system::firewall_status))
        .route("/firewall/recovery", any(compat::firewall_unsupported))
        .route("/firewall/recovery/{key}", any(compat::firewall_unsupported))
        .route("/firewall/recovery/apply", any(compat::firewall_unsupported))
        .route("/firewall/recovery/plans", any(compat::firewall_unsupported))
        .route("/logscenter", get(modules::logs_center))
        .route("/logscenter/{*rest}", any(logscenter::dispatch))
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
        .route("/webservice/{rule_key}/subrulegrouporderupdate", put(webservice::update_sub_rule_group_order))
        .route("/webservice/{rule_key}/group-subrule-order", patch(webservice::update_sub_rule_group_order).put(webservice::update_sub_rule_group_order))
        .route("/webservice/{rule_key}/{sub_key}/config", get(webservice::get_sub_rule).put(webservice::update_sub_rule_config).delete(webservice::delete_sub_rule))
        .route("/webservice/{rule_key}/{sub_key}/group", patch(webservice::update_sub_rule_group))
        .route("/webservice/{rule_key}/{sub_key}/backend-pool", put(webservice::update_backend_pool))
        .route("/webservice/{rule_key}/{sub_key}/backend-pool/status", get(webservice::backend_pool_status))
        .route("/webservice/{rule_key}/{sub_key}/dynamic-target-port/status", get(webservice::dynamic_target_port_status))
        .route("/webservice/{rule_key}/{sub_key}/backend-errors", get(webservice::backend_errors).delete(webservice::backend_errors).post(webservice::backend_errors).put(webservice::backend_errors))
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
        .route("/ddnstasklist", get(ddns::tasklist))
        .route("/ddns", get(ddns::legacy_get_tasks).post(ddns::add).put(ddns::alter).delete(ddns::delete_task))
        .route("/ddns/task", any(ddns::legacy_task))
        .route("/ddns/task/{key}", get(ddns::query_task).delete(ddns::delete_task_path))
        .route("/ddns/configure", get(ddns::configure_get).put(ddns::configure_put).post(ddns::configure_put))
        .route("/ddns/credential-sources", get(ddns::credentials))
        .route("/ddns/enable", get(ddns::enable))
        .route("/ddns/expanded", get(ddns::expanded))
        .route("/ddns/ipsectionexpanded", get(ddns::ipsection_expanded))
        .route("/ddns/logs", get(ddns::logs))
        .route("/ddns/lastlogs", get(ddns::last_logs))
        .route("/ddns/manualSync/{key}", get(ddns::manual_sync).post(ddns::manual_sync_legacy))
        .route("/ddns/ip-source-test", post(ddns::ip_source_test))
        .route("/ddns/ipv6-selection-test", post(ddns::ipv6_selection_test))
        .route("/ddns/getipfromcmdtest", get(ddns::get_ip_from_cmd_test))
        .route("/ddns/ip-source-defaults", get(ddns::ip_source_defaults).post(ddns::ip_source_defaults))
        .route("/ddns/router-providers", get(ddns::router_providers))
        .route("/ddns/router-ssh-host-key", post(ddns::router_ssh_host_key))
        .route("/ddns/router-test", post(ddns::router_test))
        .route("/ddns/odhcpdclients", get(ddns::odhcpd_clients))
        .route("/ddns/webhooktest", post(ddns::webhook_test))
        .route("/ddns/taskorderadjustment", put(ddns::task_order))
        .route("/ddns/recordOrderadjustment/{key}", put(ddns::record_order))
        .route("/ddns/{task}/{rec}/option/{op}", put(ddns::record_option))
        .route("/ddns/{task}/{rec}", delete(ddns::delete_record))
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
        .route("/ipfliter", any(ipfilter::dispatch))
        .route("/ipfliter/{*rest}", any(ipfilter::dispatch))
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
        .route("/security-groups", any(crate::securitygroups::dispatch))
        .route("/security-groups/{*rest}", any(crate::securitygroups::dispatch))
        .route("/thirdPartyAuthManager", any(crate::thirdparty::dispatch))
        .route("/thirdPartyAuthManager/{*rest}", any(crate::thirdparty::dispatch))
        // ---- message channels / eventcenter ----
        .route("/message-channels", any(messagechannels::mc_dispatch))
        .route("/message-channels/{*rest}", any(messagechannels::mc_dispatch))
        .route("/messaging", any(messagechannels::mc_dispatch))
        .route("/messaging/{*rest}", any(messagechannels::mc_dispatch))
        .route("/eventcenter", any(eventcenter::ec_dispatch))
        .route("/eventcenter/{*rest}", any(eventcenter::ec_dispatch))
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
        .route("/webdav/ipv4list", get(compat::ipv4list))
        .route("/webdav/lastlogs", get(compat::webdav_lastlogs))
        .route("/webdav/configure", get(modules::webdav_configure).put(modules::webdav_configure).post(modules::webdav_configure))
        .route("/webdav/status", get(modules::webdav_status))
        .route("/webdav/logs", get(modules::webdav_logs))
        .route("/ftpserver/ipv4list", get(compat::ipv4list))
        .route("/ftpserver/lastlogs", get(compat::ftp_lastlogs))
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
        .route("/ipdb/download-tasks/stream", get(crate::ipdb::download_stream))
        .route("/ipdb", any(crate::ipdb::dispatch))
        .route("/ipdb/{*rest}", any(crate::ipdb::dispatch))
        .route("/ingress-protection", any(crate::ingressprotection::dispatch))
        .route("/ingress-protection/{*rest}", any(crate::ingressprotection::dispatch))
        .route("/lightpanel/{*rest}", get(modules::lightpanel_fallback).post(modules::lightpanel_fallback).put(modules::lightpanel_fallback).delete(modules::lightpanel_fallback))
        .route("/nativepasskey/state", get(crate::nativepasskey::state_get).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/config", get(crate::nativepasskey::config_get).put(crate::nativepasskey::config_put).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/entries", get(crate::nativepasskey::entries_get).post(crate::nativepasskey::entries_post).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/entries/domains", put(crate::nativepasskey::entries_domains_put).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/entries/{key}", delete(crate::nativepasskey::entries_legacy_delete).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/logs", get(crate::nativepasskey::logs_get).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/users", post(crate::nativepasskey::users_post).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/users/{key}", put(crate::nativepasskey::user_put).delete(crate::nativepasskey::user_delete).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/users/{key}/enrollment-links", post(crate::nativepasskey::enrollment_create).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/enrollment-links/{key}", delete(crate::nativepasskey::enrollment_delete).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/enrollment-links/{key}/status", get(crate::nativepasskey::enrollment_status).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/users/{key}/credentials/{rid}", put(crate::nativepasskey::credential_put).delete(crate::nativepasskey::credential_delete).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/transfer/export", post(crate::nativepasskey::transfer_export).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/transfer/preview", post(crate::nativepasskey::transfer_preview).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/transfer/import", post(crate::nativepasskey::transfer_import).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/nativepasskey/bridge/check", post(crate::nativepasskey::bridge_check).fallback(crate::nativepasskey::np_not_found_handler))
        .route("/luckyid", any(crate::luckyid::dispatch))
        .route("/luckyid/{*rest}", any(crate::luckyid::dispatch))
        // docker module (API-compatible surface)
        .route("/docker/config", get(modules::docker_config).put(modules::docker_config).post(modules::docker_config))
        .route("/docker/summary", get(modules::docker_summary))
        .route("/docker/info", get(modules::docker_info))
        .route("/docker/version", get(modules::docker_info))
        .route("/docker/system-info", get(modules::docker_system_info))
        .route("/docker/disk-usage", get(modules::docker_disk_usage))
        .route("/docker/containers", get(modules::docker_containers).post(modules::docker_container_create))
        .route("/docker/containers/stats-cached", get(modules::docker_stats_cached))
        .route("/docker/stats-cached", get(modules::docker_stats_cached))
        .route("/docker/containers/group", get(modules::generic_ok).post(modules::docker_group_set).put(modules::docker_group_set))
        .route("/docker/containers/sort-config", get(modules::docker_sort_config).put(modules::generic_ok))
        .route("/docker/containers/sort/{kind}", get(modules::generic_ok).put(modules::docker_sort_update))
        .route("/docker/containers/{key}/edit", post(modules::docker_container_edit))
        .route("/docker/containers/{key}/stats-cached", get(modules::docker_stats_cached))
        .route("/docker/containers/{key}/compose-config", get(modules::docker_container_compose_config))
        .route("/docker/containers/{key}/copy", post(modules::docker_container_copy))
        .route("/docker/containers/{key}/commit", post(modules::docker_container_commit))
        .route("/docker/containers/{key}/export", post(modules::docker_container_export))
        .route("/docker/containers/{key}/label", post(modules::docker_container_label).delete(modules::docker_container_label))
        .route("/docker/containers/{key}/files/list", get(modules::docker_container_files_list))
        .route("/docker/containers/{key}/files/read", get(modules::docker_container_files_read))
        .route("/docker/containers/{key}/files/download.withoutcompression", get(modules::docker_container_files_download))
        .route("/docker/containers/{key}/files/write", post(modules::docker_container_files_write))
        .route("/docker/containers/{key}/files/upload", post(modules::docker_container_files_upload))
        .route("/docker/containers/{key}/files/mkdir", post(modules::docker_container_files_mkdir))
        .route("/docker/containers/{key}/files/touch", post(modules::docker_container_files_touch))
        .route("/docker/containers/{key}/files/rename", post(modules::docker_container_files_rename))
        .route("/docker/containers/{key}/files/chmod", post(modules::docker_container_files_chmod))
        .route("/docker/containers/{key}/files/copy", post(modules::docker_container_files_copy))
        .route("/docker/containers/{key}/files/search", post(modules::docker_container_files_search))
        .route("/docker/containers/{key}/files/resolve-link", get(modules::docker_container_files_resolve))
        .route("/docker/containers/{key}/files/preview-archive", get(modules::docker_container_files_preview))
        .route("/docker/containers/{key}/files/compress", post(modules::docker_container_files_compress))
        .route("/docker/containers/{key}/files/compress-async", post(modules::docker_container_files_compress_async))
        .route("/docker/containers/{key}/files/decompress", post(modules::docker_container_files_decompress))
        .route("/docker/containers/{key}/files/decompress-async", post(modules::docker_container_files_decompress_async))
        .route("/docker/containers/{key}/files", delete(modules::docker_container_files_delete))
        .route("/docker/containers/{key}/{action}", get(modules::docker_container_action).post(modules::docker_container_action).delete(modules::docker_container_action))
        .route("/docker/containers/{key}", get(modules::docker_container_get).delete(modules::docker_container_delete))
        .route("/docker/images", get(modules::docker_images))
        .route("/docker/images/pull", post(modules::docker_image_pull))
        .route("/docker/images/pull-async", post(modules::docker_image_pull_async))
        .route("/docker/images/pull-with-backup", post(modules::docker_image_pull_with_backup))
        .route("/docker/images/remove", delete(modules::docker_image_remove_query))
        .route("/docker/images/upgrade-status", get(modules::docker_image_upgrade_status).delete(modules::docker_image_upgrade_status_clear))
        .route("/docker/images/upgrade-check", post(modules::docker_image_upgrade_check))
        .route("/docker/images/upgrade-check-ws", get(modules::docker_image_upgrade_check_ws))
        .route("/docker/images/upgrade-check-metadata", post(modules::docker_image_upgrade_check_metadata))
        .route("/docker/images/upgrade-dismiss", post(modules::docker_image_upgrade_dismiss))
        .route("/docker/images/upgrade-cleanup", post(modules::docker_image_upgrade_cleanup))
        .route("/docker/images/upgrade-plan", post(modules::docker_image_upgrade_plan))
        .route("/docker/images/upgrade-containers-async", post(modules::docker_image_upgrade_containers_async))
        .route("/docker/images/remove-saved-digest", post(modules::docker_image_remove_saved_digest))
        .route("/docker/images/backup-tag", post(modules::docker_image_backup_tag))
        .route("/docker/images/containers", get(modules::docker_image_containers))
        .route("/docker/images/search", post(modules::docker_image_search))
        .route("/docker/images/push", post(modules::docker_image_push))
        .route("/docker/images/build", post(modules::docker_image_build))
        .route("/docker/images/build-from-git", post(modules::docker_image_build_from_git))
        .route("/docker/images/build-from-zip", post(modules::docker_image_build_from_zip))
        .route("/docker/images/import", post(modules::docker_image_import))
        .route("/docker/images/load", post(modules::docker_image_load))
        .route("/docker/images/{key}/tag", post(modules::docker_image_tag))
        .route("/docker/images/{key}/history", get(modules::docker_image_history))
        .route("/docker/images/{key}/tags", get(modules::docker_image_tags))
        .route("/docker/images/{key}/filesystem", get(modules::docker_image_filesystem))
        .route("/docker/images/{key}", get(modules::docker_image_get).delete(modules::docker_image_delete))
        .route("/docker/images/{key}/{action}", get(modules::docker_image_get).post(modules::docker_image_action).delete(modules::docker_image_action))
        .route("/docker/networks", get(modules::docker_networks).post(modules::docker_network_create))
        .route("/docker/networks/create", post(modules::docker_network_create))
        .route("/docker/networks/{key}", get(modules::docker_network_get).delete(modules::docker_network_delete))
        .route("/docker/networks/{key}/{action}", delete(modules::docker_network_action))
        .route("/docker/volumes/export", get(modules::docker_volume_export))
        .route("/docker/volumes/import", post(modules::docker_volume_import))
        .route("/docker/volumes/backup/status", get(modules::docker_backup_status))
        .route("/docker/volumes/create", post(modules::docker_volume_create))
        .route("/docker/volumes/{key}/backup/cancel", delete(modules::docker_backup_cancel))
        .route("/docker/volumes/{key}/backup", post(modules::docker_volume_backup))
        .route("/docker/volumes/{key}/backups/download.tar.gz", get(modules::docker_volume_backup_download))
        .route("/docker/volumes/{key}/backups/restore", post(modules::docker_volume_backup_restore))
        .route("/docker/volumes/{key}/backups/upload", post(modules::docker_volume_backup_upload))
        .route("/docker/volumes/{key}/backups", get(modules::docker_volume_backups_list).delete(modules::docker_volume_backup_delete))
        .route("/docker/volumes/{key}/{action}", delete(modules::docker_volume_action))
        .route("/docker/volumes/{key}", get(modules::docker_volume_get).delete(modules::docker_volume_delete))
        .route("/docker/volumes", get(modules::docker_volumes).post(modules::docker_volume_create))
        .route("/docker/container-groups", get(modules::docker_groups).post(modules::docker_group_add).put(modules::docker_group_update).delete(modules::docker_group_delete))
        .route("/docker/container-groups/collapsed", get(modules::docker_group_collapsed_get).put(modules::docker_group_collapsed_update))
        .route("/docker/container-groups/collapsed/states", get(modules::docker_group_collapsed_get))
        .route("/docker/container-groups/count", get(modules::docker_group_count))
        .route("/docker/labels", get(modules::docker_labels))
        .route("/docker/labels/{key}/containers", get(modules::docker_label_containers))
        .route("/docker/registry/mirrors", get(modules::docker_registry_mirrors).put(modules::docker_registry_mirrors).post(modules::docker_registry_mirrors).delete(modules::docker_registry_mirrors))
        .route("/docker/registry/credentials", get(modules::docker_registry_credentials).post(modules::docker_registry_credentials).delete(modules::docker_registry_credentials))
        .route("/docker/registry/credentials/check", post(modules::docker_registry_check))
        .route("/docker/compose/projects", get(modules::docker_compose_projects))
        .route("/docker/compose/config", get(modules::docker_compose_config).post(modules::docker_compose_config))
        .route("/docker/compose/read-file", post(modules::docker_compose_read_file))
        .route("/docker/compose/update-config", post(modules::docker_compose_update_config))
        .route("/docker/compose/dockerfile", post(modules::docker_compose_read_dockerfile))
        .route("/docker/compose/update-dockerfile", post(modules::docker_compose_update_dockerfile))
        .route("/docker/compose/discover", post(modules::docker_compose_discover))
        .route("/docker/compose/containers-for-cron", get(modules::docker_compose_containers_for_cron))
        .route("/docker/compose/preflight", post(modules::docker_compose_preflight))
        .route("/docker/compose/backup", post(modules::docker_compose_backup))
        .route("/docker/compose/backup/status", get(modules::docker_backup_status))
        .route("/docker/compose/restore", post(modules::docker_compose_restore))
        .route("/docker/compose/up-async", post(modules::docker_compose_action))
        .route("/docker/compose/down-async", post(modules::docker_compose_action))
        .route("/docker/compose/start-async", post(modules::docker_compose_action))
        .route("/docker/compose/stop-async", post(modules::docker_compose_action))
        .route("/docker/compose/restart", post(modules::docker_compose_action))
        .route("/docker/compose/up", post(modules::docker_compose_action))
        .route("/docker/compose/down", post(modules::docker_compose_action))
        .route("/docker/compose/start", post(modules::docker_compose_action))
        .route("/docker/compose/stop", post(modules::docker_compose_action))
        .route("/docker/compose/{key}/backup/cancel", delete(modules::docker_backup_cancel))
        .route("/docker/compose/{key}/backups/all", delete(modules::docker_compose_backup_delete_all))
        .route("/docker/compose/{key}/backups/download.tar.gz", get(modules::docker_compose_backup_download))
        .route("/docker/compose/{key}/backups/restore", post(modules::docker_compose_backup_restore))
        .route("/docker/compose/{key}/backups/upload", post(modules::docker_compose_backup_upload))
        .route("/docker/compose/{key}/backups", get(modules::docker_compose_backups_list).delete(modules::docker_compose_backup_delete))
        .route("/docker/compose/{key}/logs", get(modules::docker_compose_logs).post(modules::docker_compose_logs))
        .route("/docker/compose/{key}/ps", get(modules::docker_compose_ps))
        .route("/docker/compose/{key}/{action}", post(modules::docker_compose_project_action))
        .route("/docker/compose/{action}", post(modules::docker_compose_action))
        .route("/docker/tasks", get(modules::docker_tasks_list).delete(modules::docker_tasks_clear))
        .route("/docker/tasks/image-pull/active", get(modules::docker_task_image_pull_active))
        .route("/docker/tasks/{key}/{action}", post(modules::docker_task_action))
        .route("/docker/tasks/{key}", get(modules::docker_task_get).delete(modules::docker_task_delete))
        .route("/docker/logs", get(modules::docker_logs))
        .route("/docker/nodes", get(modules::docker_nodes_list))
        .route("/docker/nodes/{key}", get(modules::generic_ok))
        .route("/docker/node", get(modules::docker_nodes_list))
        .route("/docker/runtime/reconnect", post(modules::docker_runtime_reconnect))
        .route("/docker/self-container", get(modules::docker_self_container))
        .route("/docker/settings/paths/list", get(modules::docker_settings_list))
        .route("/docker/settings/paths/roots", get(modules::docker_settings_roots))
        .route("/docker/monitor/status", get(modules::docker_monitor_status))
        .route("/docker/monitor/diagnostics", get(modules::docker_monitor_diagnostics))
        .route("/docker/prune", post(modules::docker_prune))
        .route("/docker/scheduled/{key}", get(modules::generic_list_ok).post(modules::generic_ok))
        .route("/docker/{*rest}", get(modules::docker_fallback).post(modules::docker_fallback).put(modules::docker_fallback).delete(modules::docker_fallback))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api = api_router();
    let st = state.clone();
    Router::new()
        .route("/", get(official_html))
        .route("/lucky", get(official_html))
        .route("/lucky/", get(official_html))
        // Official Lucky v3.10.0 Vue console served at the root like restored-go/official.
        // The pure-Rust Yew WASM console lives under /lucky/wasm/.
        .route("/static/{*path}", get(static_asset))
        .route("/logo.svg", get(static_root_asset))
        .route("/manifest.webmanifest", get(static_manifest))
        .route("/sw.js", get(static_sw))
        .route("/lucky/wasm", get(index_html))
        .route("/lucky/wasm/", get(index_html))
        .route("/lucky/wasm/{*rest}", get(index_html))
        .route("/lucky/official", get(official_html))
        .route("/lucky/official/", get(official_html))
        .route("/lucky/official/sw.js", get(official_sw))
        .route("/lucky/official/manifest.webmanifest", get(static_manifest))
        .route("/lucky/official/logo.svg", get(official_logo))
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
        .route("/lucky/LoginPageConfig", get(lucky_login_page_config_alias))
        .route("/.well-known/acme-challenge/{token}", get(acme_challenge_http))
        .route("/_lucky/passkey/enroll", get(crate::nativepasskey::public_enrollment_page))
        .route("/_lucky/passkey/enroll/exchange", post(crate::nativepasskey::public_enrollment_exchange))
        .route("/_lucky/passkey/enroll/finish", post(crate::nativepasskey::public_enrollment_finish))
        .nest("/lucky/api", api)
        .nest("/api", api_router())
        .fallback(spa_fallback)
        // Docker image load/import, container file uploads and backup restores can be large.
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(st, auth_middleware))
        .layer(CompressionLayer::new())
        .with_state(state)
}

async fn index_html(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("index.html"), true).await
}

async fn official_html(State(state): State<Arc<AppState>>) -> Response {
    // Prefer the official console shell bundled with the Rust tree, then fall
    // back to an external official site directory passed via -web.
    let official = state.web_dir.join("official.html");
    if tokio::fs::metadata(&official).await.map(|m| m.is_file()).unwrap_or(false) {
        return serve_cached_file(&state, official, true).await;
    }
    serve_cached_file(&state, state.web_dir.join("index.html"), true).await
}

async fn official_sw(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("sw.js"), false).await
}

async fn official_logo(State(state): State<Arc<AppState>>) -> Response {
    serve_cached_file(&state, state.web_dir.join("logo.svg"), false).await
}

async fn lucky_login_page_config_alias(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    // The restored-go server rejects a bare /lucky/LoginPageConfig with 404,
    // while the legacy SPA smoke surface reads the login-page JSON without
    // checking status, and the official Vue console polls the alias with
    // ?origin=...&_=... cache-busters and expects a 200. Serve 200 when a
    // query is present and 404 (with the same JSON body) for the bare alias.
    let mut resp = system::login_page_config(State(state)).await;
    if uri.query().map(|q| q.is_empty()).unwrap_or(true) {
        *resp.status_mut() = StatusCode::NOT_FOUND;
    }
    resp
}

async fn spa_fallback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/lucky/api/") || path.starts_with("/api/") || path == "/lucky/api" || path == "/api" {
        return (StatusCode::NOT_FOUND, "Are you ok？").into_response();
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    if path == "/lucky/wasm" || path == "/lucky/wasm/" || path.starts_with("/lucky/wasm/") {
        index_html(State(state)).await
    } else if path.starts_with("/static/") {
        (StatusCode::NOT_FOUND, "Are you ok？").into_response()
    } else {
        official_html(State(state)).await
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
        || p.starts_with("/api/oauth/callback")
        || p.starts_with("/api/oauth/providers")
        || p.starts_with("/api/account-recovery/")
        || p.starts_with("/api/login/passkey/")
        || p.starts_with("/api/passkey/")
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
        if method == Method::GET && p == "/api/ipdb/download-tasks/stream" {
            let ticket = q(req.uri(), "Lucky-Temp-Access-Ticket").unwrap_or_default();
            if !ticket.is_empty() {
                if state.auth.consume_temp_ticket(&ticket, p, "GET") {
                    authorized = true;
                } else {
                    let mut resp = (StatusCode::UNAUTHORIZED, "invalid ticket").into_response();
                    add_cors(&state, req.headers(), resp.headers_mut());
                    return resp;
                }
            }
        }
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
                if p_norm == "/api/natdetect/ws" {
                    if !t.is_empty() {
                        authorized = true;
                    }
                } else if state.auth.consume_temp_ticket(&t, p_norm, method.as_str()) {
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
