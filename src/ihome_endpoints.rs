// Recovered from the retained public ihome SPA bundle and all webpack chunks.
// wrapper: params = GET query, data = JSON body, none = no caller fields.
// `{}` is one closed dynamic path segment.
pub const ENDPOINTS: &[(&str, &str, &str, bool)] = &[
    ("/ai_history", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/ai_recommend", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal", "GET", "params", false),     // chunk-7cb6e2d3.0e07d10d.js
    ("/appeal", "POST", "data", false),      // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal/appeal_praise/{}", "POST", "none", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal/appeal_reply/{}", "POST", "data", true), // ihome-get-only-script-03.js
    ("/appeal/appeal_restart/{}", "POST", "data", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal/my_appreal", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/appeal/my_appreal/{}", "GET", "none", true), // ihome-get-only-script-03.js
    ("/appeal/my_follow", "GET", "params", false), // chunk-4311fe2a.cd2230d5.js
    ("/appeal/withdraw", "POST", "data", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal/xfb/store", "POST", "data", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal/{}", "GET", "none", true),     // ihome-get-only-script-03.js
    ("/appeal/{}/appraise", "POST", "data", true), // chunk-7cb6e2d3.0e07d10d.js
    ("/appeal_follow/{}", "POST", "data", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/appeal_tread/{}", "POST", "none", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/appraise/my_appraise", "GET", "params", false), // chunk-5cf0878b.ec70c3ee.js
    ("/appraise/wait_department/{}", "GET", "params", true), // chunk-7cb6e2d3.0e07d10d.js
    ("/comment", "POST", "data", false),     // ihome-get-only-script-03.js
    ("/comment/my_comment", "GET", "params", false), // chunk-8f845d2e.20dc2817.js
    ("/comment/{}", "GET", "params", true),  // ihome-get-only-script-03.js
    ("/comment_reply/{}", "POST", "data", true), // ihome-get-only-script-03.js
    ("/comment_reply_reply/{}", "POST", "data", true), // ihome-get-only-script-03.js
    ("/department", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/department?limit=1000", "GET", "params", false), // ihome-get-only-script-03.js
    ("/general_set/{}", "GET", "none", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/general_set_more", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/manager/appeal/appeal_reply/{}", "POST", "data", true), // ihome-get-only-script-03.js
    ("/manager/appeal/index", "GET", "params", false), // ihome-get-only-script-03.js
    ("/manager/appeal/revoke_list", "GET", "params", false), // ihome-get-only-script-03.js
    ("/manager/appeal/revoke_show/{}", "GET", "none", true), // ihome-get-only-script-03.js
    ("/manager/appeal/show/{}", "GET", "none", true), // ihome-get-only-script-03.js
    ("/manager/appeal/status_count", "GET", "params", false), // ihome-get-only-script-03.js
    ("/manager/appeal/visible_range/{}", "POST", "none", true), // chunk-f0ac7e1a.e0841e9f.js
    ("/manager/department", "GET", "params", false), // ihome-get-only-script-03.js
    ("/manager/department/appeal_count", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/manager/department/appeal_hfsj", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/manager/department/appeal_myd", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/manager/department/assignUser", "GET", "none", false), // ihome-get-only-script-03.js
    (
        "/manager/department/create_department_user",
        "POST",
        "data",
        false,
    ), // ihome-get-only-script-03.js
    (
        "/manager/department/department_users",
        "GET",
        "params",
        false,
    ), // ihome-get-only-script-03.js
    (
        "/manager/department/department_users_like",
        "GET",
        "params",
        false,
    ), // ihome-get-only-script-03.js
    (
        "/manager/department/list?limit=1000",
        "GET",
        "params",
        false,
    ), // chunk-f0ac7e1a.e0841e9f.js
    ("/manager/department/mrsql", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    (
        "/manager/department/remove_department_user",
        "POST",
        "data",
        false,
    ), // ihome-get-only-script-03.js
    ("/manager/department/sqzs", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    (
        "/manager/department/switch_department_user",
        "POST",
        "data",
        false,
    ), // ihome-get-only-script-03.js
    ("/manager/department/update", "POST", "data", false), // ihome-get-only-script-03.js
    ("/manager/department/user", "POST", "data", false), // ihome-get-only-script-03.js
    ("/manager/department/zrs", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/manager/roster/index", "GET", "params", false), // ihome-get-only-script-03.js
    ("/manager/roster/store", "POST", "data", false), // ihome-get-only-script-03.js
    ("/manager/user", "GET", "none", false), // ihome-get-only-script-03.js
    ("/manager/xfb/store", "POST", "data", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/mobile/category", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/mobile/platform", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/mobile/types?type_mark=SQLB", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/mobile/types?type_mark=TAG", "GET", "params", false), // chunk-f0ac7e1a.e0841e9f.js
    ("/notice", "GET", "params", false),     // chunk-7cb6e2d3.0e07d10d.js
    ("/notice/annex/download?", "GET", "params", false), // notice-helper
    ("/user/user_info", "GET", "params", false), // chunk-7cb6e2d3.0e07d10d.js
    ("/user_agree", "POST", "none", false),  // chunk-f0ac7e1a.e0841e9f.js
];
