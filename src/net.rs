//! Opt-in, allowlisted HTTP sources with a private byte-preserving cache.
//!
//! Cache reads never open the governor or construct an HTTP client. Every remote
//! observation, including robots.txt, owns a shared governor lease until its body
//! is validated and cache persistence completes. Errors contain no remote data.

use crate::governor::{self, Governor, Outcome, RequestKind, RequestLease};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_CACHE_BYTES: u64 = 12 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
const MAX_URL: usize = 16 * 1024;
const ARCHIVE_ROBOTS_URL: &str = "https://web.archive.org/robots.txt";
const ORGANIZATIONS_ROBOTS_URL: &str = "https://www.buaa.edu.cn/robots.txt";
/// News-center host that replaced the retired `www.buaa.edu.cn/xwzx.htm`
/// listing. `robots.txt` is absent (404) on this host, which the policy
/// treats as "no restrictions".
const ANNOUNCEMENTS_ROBOTS_URL: &str = "https://news.buaa.edu.cn/robots.txt";
/// Section listing slugs served by the news center. The university-wide
/// notice/announcement section is `tzgg` (通知公告); the rest are news
/// sections. College subdomains use separate explicit profiles because each
/// runs a different CMS layout; no single parser or domain-wide crawl is
/// implied.
const ANNOUNCEMENT_CATEGORIES: &[&str] = &[
    "tzgg", "zhxw", "ztxw", "bhrw", "xyfc_new", "kjzx_new", "mtbh_new", "gybh_new", "spxw1",
    "wyyd_new",
];

/// News-center paths the announcements profile may read: the (absent)
/// robots file, a section listing `/\<slug>.htm` or its page
/// `/\<slug>\/N.htm`, and an article `/info/\<digits>\/\<digits>.htm`.
/// Anything else is rejected before a request is formed.
fn announcements_path_allowed(path: &str) -> bool {
    let rest = match path.strip_prefix('/') {
        Some(value) => value,
        None => return false,
    };
    if rest == "robots.txt" {
        return true;
    }
    if let Some(tail) = rest
        .strip_prefix("info/")
        .and_then(|value| value.strip_suffix(".htm"))
    {
        return match tail.split_once('/') {
            Some((category, id)) => {
                !category.is_empty()
                    && category.bytes().all(|b| b.is_ascii_digit())
                    && !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_digit())
            }
            None => false,
        };
    }
    let stem = match rest.strip_suffix(".htm") {
        Some(value) => value,
        None => return false,
    };
    let (slug, page) = match stem.rsplit_once('/') {
        Some((slug, page)) => (slug, Some(page)),
        None => (stem, None),
    };
    if !ANNOUNCEMENT_CATEGORIES.contains(&slug) {
        return false;
    }
    match page {
        None => true,
        Some(page) => !page.is_empty() && page.bytes().all(|b| b.is_ascii_digit()),
    }
}
pub(crate) const ORGANIZATIONS_URL: &str = "https://www.buaa.edu.cn/jgsz/jxkyjg02.htm";
const SPOC_ROBOTS_URL: &str = "https://spoc.buaa.edu.cn/robots.txt";
pub(crate) const SPOC_ROOT_URL: &str = "https://spoc.buaa.edu.cn/";
pub(crate) const SPOC_ENTRY_URL: &str = "https://spoc.buaa.edu.cn/spocnew/";
pub(crate) const CLASSROOM_ORIGIN: &str = "https://classroom.msa.buaa.edu.cn";
pub(crate) const CLASSROOM_TRANSCRIPT_PATH: &str = "/courseapi/v3/web-socket/search-trans-result";
pub(crate) const CLASSROOM_PPT_PATH: &str = "/pptnote/v1/schedule/search-ppt";
const CLASSROOM_ROBOTS_URL: &str = "https://classroom.msa.buaa.edu.cn/robots.txt";
/// Bounded server-directed hops on the session-bound transcript read. A
/// redirect beyond this count ends the chain and is refused like any other
/// redirect.
const MAX_TRANSCRIPT_REDIRECTS: usize = 4;

pub(crate) fn classroom_json_mime(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            let mime = value.trim();
            mime.eq_ignore_ascii_case("application/json") || mime.eq_ignore_ascii_case("text/html")
        })
}

fn classroom_source_url_allowed(url: &Url) -> bool {
    if url.path() == CLASSROOM_PPT_PATH {
        return classroom_ppt_query_allowed(url);
    }
    let required = match url.path() {
        "/courseapi/v3/portal-home-setting/get-sub-info" => 0b111,
        "/courseapi/v3/multi-search/get-sub-detail" => 0b010,
        _ => return false,
    };
    let mut seen = 0;
    for (key, value) in url.query_pairs() {
        let bit = match key.as_ref() {
            "course_id" => 0b001,
            "sub_id" => 0b010,
            "tenant_code" if value == "21" => 0b100,
            _ => return false,
        };
        if required & bit == 0 || seen & bit != 0 {
            return false;
        }
        if value.is_empty()
            || value.len() > 20
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || !value.parse::<u64>().is_ok_and(|id| id > 0)
        {
            return false;
        }
        seen |= bit;
    }
    seen == required
}

pub(crate) fn classroom_ppt_guid(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn classroom_ppt_query_allowed(url: &Url) -> bool {
    let mut seen = [false; 5];
    for pair in url.query().unwrap_or_default().split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return false;
        };
        let index = match key {
            "course_id" => 0,
            "sub_id" => 1,
            "resource_guid" => 2,
            "page" => 3,
            "per_page" => 4,
            _ => return false,
        };
        let valid = if key == "resource_guid" {
            classroom_ppt_guid(value)
        } else {
            value.len() <= 20
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u64>().is_ok_and(|number| {
                    number > 0 && (index < 3 || number <= 512)
                })
        };
        if seen[index] || !valid {
            return false;
        }
        seen[index] = true;
    }
    seen == [true; 5]
}

fn classroom_transcript_url_allowed(url: &Url) -> bool {
    if url.path() != CLASSROOM_TRANSCRIPT_PATH {
        return false;
    }
    let mut format = false;
    let mut lesson = false;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "format" if !format && value == "json" => format = true,
            "sub_id"
                if !lesson
                    && !value.is_empty()
                    && value.len() <= 20
                    && value.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                lesson = true
            }
            _ => return false,
        }
    }
    format && lesson
}

fn spoc_script_path_allowed(path: &str) -> bool {
    let Some(file) = path
        .strip_prefix("/spocnew/js/")
        .and_then(|file| file.strip_suffix(".js"))
    else {
        return false;
    };
    let Some((name, fingerprint)) = file.rsplit_once('.') else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && fingerprint.len() == 8
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(crate) fn spoc_script_url_allowed(url: &Url) -> bool {
    spoc_script_path_allowed(url.path()) && SourceProfile::Spoc.validate_url(url).is_ok()
}

pub(crate) const SCSE_ROOT_URL: &str = "https://scse.buaa.edu.cn/";
pub(crate) const SCSE_NOTICES_URL: &str = "https://scse.buaa.edu.cn/xwgg/gggs.htm";
const SCSE_ROBOTS_URL: &str = "https://scse.buaa.edu.cn/robots.txt";
pub(crate) const IC_ROOT_URL: &str = "https://ic.buaa.edu.cn/";
pub(crate) const IC_NOTICES_URL: &str = "https://ic.buaa.edu.cn/tzgg.htm";
const IC_ROBOTS_URL: &str = "https://ic.buaa.edu.cn/robots.txt";
pub(crate) const AVIATION_ROOT_URL: &str = "https://aviation.buaa.edu.cn/";
pub(crate) const AVIATION_NOTICES_URL: &str = "https://aviation.buaa.edu.cn/xsgz1/tzgg.htm";
pub(crate) const AVIATION_PUBLIC_NOTICES_URL: &str = "https://aviation.buaa.edu.cn/gkgs.htm";
const AVIATION_ROBOTS_URL: &str = "https://aviation.buaa.edu.cn/robots.txt";
pub(crate) const BEIJING_ROOT_URL: &str = "https://beijing.buaa.edu.cn/";
pub(crate) const BEIJING_NOTICES_URL: &str = "https://beijing.buaa.edu.cn/xwdt/gggs.htm";
const BEIJING_ROBOTS_URL: &str = "https://beijing.buaa.edu.cn/robots.txt";
pub(crate) const SHENYUAN_ROOT_URL: &str = "https://hc.buaa.edu.cn/";
pub(crate) const SHENYUAN_NOTICES_URL: &str = "https://hc.buaa.edu.cn/index/tzgg.htm";
const SHENYUAN_ROBOTS_URL: &str = "https://hc.buaa.edu.cn/robots.txt";
pub(crate) const H3I_ROOT_URL: &str = "https://h3i.buaa.edu.cn/index.htm";
pub(crate) const H3I_NOTICES_URL: &str = "https://h3i.buaa.edu.cn/rcpy/cpgg.htm";
const H3I_ROBOTS_URL: &str = "https://h3i.buaa.edu.cn/robots.txt";
pub(crate) const ZFAI_ROOT_URL: &str = "https://zfai.buaa.edu.cn/";
pub(crate) const ZFAI_NOTICES_URL: &str = "https://zfai.buaa.edu.cn/xxgg1.htm";
const ZFAI_ROBOTS_URL: &str = "https://zfai.buaa.edu.cn/robots.txt";
pub(crate) const IIIF_ROOT_URL: &str = "https://iiif.buaa.edu.cn/";
pub(crate) const IIIF_NOTICES_URL: &str = "https://iiif.buaa.edu.cn/xwgg/tzgg.htm";
const IIIF_ROBOTS_URL: &str = "https://iiif.buaa.edu.cn/robots.txt";
pub(crate) const MSE_ROOT_URL: &str = "https://mse.buaa.edu.cn/";
pub(crate) const MSE_NOTICES_URL: &str = "https://mse.buaa.edu.cn/xwdt/gggs.htm";
const MSE_ROBOTS_URL: &str = "https://mse.buaa.edu.cn/robots.txt";
pub(crate) const RSE_ROOT_URL: &str = "https://rse.buaa.edu.cn/";
const RSE_ROBOTS_URL: &str = "https://rse.buaa.edu.cn/robots.txt";
pub(crate) const SEPE_ROOT_URL: &str = "https://sepe.buaa.edu.cn/";
pub(crate) const SEPE_NOTICES_URL: &str = "https://sepe.buaa.edu.cn/xwdt/gggs.htm";
const SEPE_ROBOTS_URL: &str = "https://sepe.buaa.edu.cn/robots.txt";
pub(crate) const MATH_ROOT_URL: &str = "https://math.buaa.edu.cn/";
pub(crate) const MATH_NOTICES_URL: &str = "https://math.buaa.edu.cn/index/xygg.htm";
const MATH_ROBOTS_URL: &str = "https://math.buaa.edu.cn/robots.txt";
pub(crate) const SOFT_ROOT_URL: &str = "https://soft.buaa.edu.cn/";
pub(crate) const SOFT_NOTICES_URL: &str = "https://soft.buaa.edu.cn/xwdt/gggs/tzgg.htm";
const SOFT_ROBOTS_URL: &str = "https://soft.buaa.edu.cn/robots.txt";
pub(crate) const TRANSPORTATION_ROOT_URL: &str = "https://transportation.buaa.edu.cn/";
pub(crate) const TRANSPORTATION_NOTICES_URL: &str =
    "https://transportation.buaa.edu.cn/xwdt/gggs.htm";
const TRANSPORTATION_ROBOTS_URL: &str = "https://transportation.buaa.edu.cn/robots.txt";
pub(crate) const PHYSICS_ROOT_URL: &str = "https://physics.buaa.edu.cn/";
pub(crate) const PHYSICS_NOTICES_URL: &str = "https://physics.buaa.edu.cn/index/tzgg.htm";
const PHYSICS_ROBOTS_URL: &str = "https://physics.buaa.edu.cn/robots.txt";
pub(crate) const SCE_ROOT_URL: &str = "https://sce.buaa.edu.cn/";
pub(crate) const SCE_NOTICES_URL: &str = "https://sce.buaa.edu.cn/xwzx/xyxw.htm";
const SCE_ROBOTS_URL: &str = "https://sce.buaa.edu.cn/robots.txt";

pub(crate) fn sce_path_allowed(path: &str) -> bool {
    if cms_pdf_path_allowed(path) {
        return true;
    }
    if matches!(path, "/" | "/robots.txt" | "/xwzx/xyxw.htm") {
        return true;
    }
    path.strip_prefix("/xwzx/xyxw/")
        .or_else(|| path.strip_prefix("/info/1013/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) const ASE_ROOT_URL: &str = "https://ase.buaa.edu.cn/";
pub(crate) const ASE_NOTICES_URL: &str = "https://ase.buaa.edu.cn/zhxw/tzgg.htm";
const ASE_ROBOTS_URL: &str = "https://ase.buaa.edu.cn/robots.txt";

pub(crate) fn ase_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/zhxw/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/zhxw/tzgg/")
        .or_else(|| path.strip_prefix("/info/1052/"))
        .or_else(|| path.strip_prefix("/info/1285/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) const HSS_ROOT_URL: &str = "https://www.hss.buaa.edu.cn/";
pub(crate) const HSS_NOTICES_URL: &str = "https://www.hss.buaa.edu.cn/xwzx1/tzgg.htm";
const HSS_ROBOTS_URL: &str = "https://www.hss.buaa.edu.cn/robots.txt";

pub(crate) fn hss_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwzx1/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/xwzx1/tzgg/")
        .or_else(|| path.strip_prefix("/info/1103/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) const DEPT3_ROOT_URL: &str = "https://dept3.buaa.edu.cn/";
pub(crate) const DEPT3_NOTICES_URL: &str = "https://dept3.buaa.edu.cn/xwdt/gggs/tzgg.htm";
const DEPT3_ROBOTS_URL: &str = "https://dept3.buaa.edu.cn/robots.txt";

pub(crate) fn dept3_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gggs/tzgg.htm") {
        return true;
    }
    ["/info/1093/", "/info/1014/"].into_iter().any(|prefix| {
        path.strip_prefix(prefix)
            .and_then(|stem| stem.strip_suffix(".htm"))
            .is_some_and(|stem| {
                !stem.is_empty()
                    && stem.len() <= 10
                    && stem.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

pub(crate) const SSE_ROOT_URL: &str = "https://sse.buaa.edu.cn/";
pub(crate) const SSE_NOTICES_URL: &str = "https://sse.buaa.edu.cn/xwdt/gsgg/tzgg.htm";
const SSE_ROBOTS_URL: &str = "https://sse.buaa.edu.cn/robots.txt";
pub(crate) const SEM_ROOT_URL: &str = "https://sem.buaa.edu.cn/";
pub(crate) const SEM_NOTICES_URL: &str = "https://sem.buaa.edu.cn/xwdt/tzgg.htm";
const SEM_ROBOTS_URL: &str = "https://sem.buaa.edu.cn/robots.txt";
pub(crate) const FLD_ROOT_URL: &str = "https://fld.buaa.edu.cn/";
pub(crate) const FLD_NOTICES_URL: &str = "https://fld.buaa.edu.cn/xwzx/zxtz.htm";
const FLD_ROBOTS_URL: &str = "https://fld.buaa.edu.cn/robots.txt";
pub(crate) const WRJ_ROOT_URL: &str = "https://wrj.buaa.edu.cn/";
pub(crate) const WRJ_NOTICES_URL: &str = "https://wrj.buaa.edu.cn/xwgg/tzgg.htm";
const WRJ_ROBOTS_URL: &str = "https://wrj.buaa.edu.cn/robots.txt";
pub(crate) const YQGDXY_ROOT_URL: &str = "https://yqgdxy.buaa.edu.cn/";
pub(crate) const YQGDXY_NOTICES_URL: &str = "https://yqgdxy.buaa.edu.cn/tzgg.htm";
const YQGDXY_ROBOTS_URL: &str = "https://yqgdxy.buaa.edu.cn/robots.txt";

pub(crate) fn yqgdxy_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/tzgg.htm") {
        return true;
    }
    ["/tzgg/", "/info/1053/"].into_iter().any(|prefix| {
        path.strip_prefix(prefix)
            .and_then(|stem| stem.strip_suffix(".htm"))
            .is_some_and(|stem| {
                !stem.is_empty()
                    && stem.len() <= 10
                    && stem.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}
pub(crate) const SA_ROOT_URL: &str = "https://www.sa.buaa.edu.cn/";
const SA_ROBOTS_URL: &str = "https://www.sa.buaa.edu.cn/robots.txt";
pub(crate) const BME_ROOT_URL: &str = "https://bme.buaa.edu.cn/";
pub(crate) const BME_NOTICES_URL: &str = "https://bme.buaa.edu.cn/newsList.aspx?catID=13";
const BME_ROBOTS_URL: &str = "https://bme.buaa.edu.cn/robots.txt";
pub(crate) const YGY_ROOT_URL: &str = "https://ygy.buaa.edu.cn/";
pub(crate) const YGY_NOTICES_URL: &str = "https://ygy.buaa.edu.cn/tzgg/yggg.htm";
const YGY_ROBOTS_URL: &str = "https://ygy.buaa.edu.cn/robots.txt";
pub(crate) const CST_ROOT_URL: &str = "https://cst.buaa.edu.cn/";
pub(crate) const CST_NOTICES_URL: &str = "https://cst.buaa.edu.cn/index/tzgg.htm";
const CST_ROBOTS_URL: &str = "https://cst.buaa.edu.cn/robots.txt";
pub(crate) const IAI_ROOT_URL: &str = "https://iai.buaa.edu.cn/";
pub(crate) const IAI_NOTICES_URL: &str = "https://iai.buaa.edu.cn/index/tzgg.htm";
const IAI_ROBOTS_URL: &str = "https://iai.buaa.edu.cn/robots.txt";

pub(crate) fn sepe_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gggs.htm") {
        return true;
    }
    path.strip_prefix("/xwdt/gggs/")
        .or_else(|| path.strip_prefix("/info/1078/"))
        .or_else(|| path.strip_prefix("/info/1093/"))
        .or_else(|| path.strip_prefix("/info/1080/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn math_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/index/xygg.htm") {
        return true;
    }
    path.strip_prefix("/info/1294/")
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn soft_path_allowed(path: &str) -> bool {
    if matches!(
        path,
        "/" | "/robots.txt" | "/xwdt/gggs.htm" | "/xwdt/gggs/tzgg.htm"
    ) {
        return true;
    }
    path.strip_prefix("/xwdt/gggs/tzgg/")
        .or_else(|| path.strip_prefix("/info/1095/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn transportation_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gggs.htm") {
        return true;
    }
    path.strip_prefix("/xwdt/gggs/")
        .or_else(|| path.strip_prefix("/info/1058/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn physics_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/index/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/index/tzgg/")
        .or_else(|| path.strip_prefix("/info/1252/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn sse_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gsgg/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/xwdt/gsgg/tzgg/")
        .or_else(|| path.strip_prefix("/info/1078/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn sem_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/xwdt/tzgg/")
        .or_else(|| path.strip_prefix("/info/1024/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn fld_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwzx/zxtz.htm") {
        return true;
    }
    path.strip_prefix("/xwzx/zxtz/")
        .or_else(|| path.strip_prefix("/info/1011/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn wrj_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwgg/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/xwgg/tzgg/")
        .or_else(|| path.strip_prefix("/info/1008/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}
pub(crate) fn bme_path_allowed(path: &str) -> bool {
    matches!(
        path,
        "/" | "/robots.txt" | "/newsList.aspx" | "/newsInfo.aspx"
    )
}
fn bme_query_allowed(path: &str, query: Option<&str>) -> bool {
    let Some(query) = query else {
        return matches!(path, "/" | "/robots.txt");
    };
    if query
        .bytes()
        .any(|byte| byte == b'%' || byte.is_ascii_control())
    {
        return false;
    }
    let fields = query.split('&').collect::<Vec<_>>();
    match path {
        "/newsList.aspx" => fields.len() == 1 && fields[0] == "catID=13",
        "/newsInfo.aspx" => {
            fields.len() == 3
                && fields[0] == "catID=13"
                && fields[1].strip_prefix("subcatID=").is_some_and(|value| {
                    !value.is_empty()
                        && value.len() <= 10
                        && value.bytes().all(|byte| byte.is_ascii_digit())
                })
                && fields[2].strip_prefix("curID=").is_some_and(|value| {
                    !value.is_empty()
                        && value.len() <= 10
                        && value.bytes().all(|byte| byte.is_ascii_digit())
                })
        }
        _ => false,
    }
}
pub(crate) fn bme_url_allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host_str() == Some("bme.buaa.edu.cn")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.fragment().is_none()
        && bme_path_allowed(url.path())
        && bme_query_allowed(url.path(), url.query())
}
pub(crate) fn ygy_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/tzgg/yggg.htm") {
        return true;
    }
    path.strip_prefix("/tzgg/yggg/")
        .or_else(|| path.strip_prefix("/info/1004/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn iai_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/index.htm" | "/robots.txt" | "/index/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/index/tzgg/")
        .or_else(|| path.strip_prefix("/info/1024/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn mse_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gggs.htm") {
        return true;
    }
    path.strip_prefix("/xwdt/gggs/")
        .or_else(|| path.strip_prefix("/info/1061/"))
        .or_else(|| path.strip_prefix("/info/1058/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn sa_path_allowed(path: &str) -> bool {
    matches!(path, "/" | "/robots.txt")
}

pub(crate) fn iiif_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwgg/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/xwgg/tzgg/")
        .or_else(|| path.strip_prefix("/info/1186/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn zfai_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xxgg1.htm") {
        return true;
    }
    path.strip_prefix("/xxgg1/")
        .or_else(|| path.strip_prefix("/info/1196/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn h3i_path_allowed(path: &str) -> bool {
    if matches!(path, "/index.htm" | "/robots.txt" | "/rcpy/cpgg.htm") {
        return true;
    }
    path.strip_prefix("/info/1141/")
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn shenyuan_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/index/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/index/tzgg/")
        .or_else(|| path.strip_prefix("/info/1083/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn beijing_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xwdt/gggs.htm") {
        return true;
    }
    path.strip_prefix("/info/1014/")
        .or_else(|| path.strip_prefix("/xwdt/gggs/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn aviation_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/xsgz1/tzgg.htm" | "/gkgs.htm") {
        return true;
    }
    path.strip_prefix("/info/1061/")
        .or_else(|| path.strip_prefix("/xsgz1/tzgg/"))
        .or_else(|| path.strip_prefix("/gkgs/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn ic_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/tzgg.htm") {
        return true;
    }
    let stem = path
        .strip_prefix("/tzgg/")
        .or_else(|| path.strip_prefix("/info/1042/"))
        .and_then(|stem| stem.strip_suffix(".htm"));
    stem.is_some_and(|stem| {
        !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
    })
}

pub(crate) fn cst_path_allowed(path: &str) -> bool {
    if matches!(path, "/" | "/robots.txt" | "/index/tzgg.htm") {
        return true;
    }
    path.strip_prefix("/index/tzgg/")
        .or_else(|| path.strip_prefix("/info/1102/"))
        .and_then(|stem| stem.strip_suffix(".htm"))
        .is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 10 && stem.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn cms_pdf_path_allowed(path: &str) -> bool {
    let Some(tail) = path.strip_prefix("/__local/") else {
        return false;
    };
    let mut parts = tail.split('/');
    let (Some(first), Some(second), Some(third), Some(file), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let hex = |value: &str, length: usize| {
        value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    if !hex(first, 1) || !hex(second, 2) || !hex(third, 2) {
        return false;
    }
    let Some(stem) = file.strip_suffix(".pdf") else {
        return false;
    };
    let mut fields = stem.split('_');
    let (Some(content), Some(revision), Some(size), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    hex(content, 27)
        && hex(revision, 8)
        && !size.is_empty()
        && size.len() <= 16
        && size.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn scse_path_allowed(path: &str) -> bool {
    if cms_pdf_path_allowed(path) {
        return true;
    }
    if matches!(path, "/" | "/robots.txt" | "/xwgg/gggs.htm") {
        return true;
    }
    if let Some(page) = path
        .strip_prefix("/xwgg/gggs/")
        .and_then(|page| page.strip_suffix(".htm"))
    {
        return !page.is_empty()
            && page.len() <= 10
            && page.bytes().all(|byte| byte.is_ascii_digit());
    }
    let Some(tail) = path
        .strip_prefix("/info/")
        .and_then(|tail| tail.strip_suffix(".htm"))
    else {
        return false;
    };
    tail.split_once('/').is_some_and(|(category, id)| {
        matches!(category, "1099" | "1299")
            && !id.is_empty()
            && id.len() <= 10
            && id.bytes().all(|byte| byte.is_ascii_digit())
    })
}
#[cfg(test)]
const ROBOTS_URL: &str = ARCHIVE_ROBOTS_URL;
const ROBOTS_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "etag",
    "last-modified",
    "memento-datetime",
    "link",
    "date",
    "x-archive-orig-date",
    "x-archive-orig-last-modified",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceProfile {
    Archive,
    Organizations,
    Announcements,
    Spoc,
    Classroom,
    Scse,
    Ic,
    Aviation,
    Beijing,
    Shenyuan,
    H3i,
    Zfai,
    Iiif,
    Mse,
    Rse,
    Sepe,
    Math,
    Soft,
    Transportation,
    Physics,
    Sce,
    Sse,
    Sem,
    Fld,
    Wrj,
    Yqgdxy,
    Ase,
    Sa,
    Hss,
    Bme,
    Ygy,
    Cst,
    Dept3,
    Iai,
}

impl SourceProfile {
    fn robots_url(self) -> &'static str {
        match self {
            Self::Archive => ARCHIVE_ROBOTS_URL,
            Self::Organizations => ORGANIZATIONS_ROBOTS_URL,
            Self::Announcements => ANNOUNCEMENTS_ROBOTS_URL,
            Self::Spoc => SPOC_ROBOTS_URL,
            Self::Classroom => CLASSROOM_ROBOTS_URL,
            Self::Scse => SCSE_ROBOTS_URL,
            Self::Ic => IC_ROBOTS_URL,
            Self::Aviation => AVIATION_ROBOTS_URL,
            Self::Beijing => BEIJING_ROBOTS_URL,
            Self::Shenyuan => SHENYUAN_ROBOTS_URL,
            Self::H3i => H3I_ROBOTS_URL,
            Self::Zfai => ZFAI_ROBOTS_URL,
            Self::Iiif => IIIF_ROBOTS_URL,
            Self::Mse => MSE_ROBOTS_URL,
            Self::Rse => RSE_ROBOTS_URL,
            Self::Sepe => SEPE_ROBOTS_URL,
            Self::Math => MATH_ROBOTS_URL,
            Self::Soft => SOFT_ROBOTS_URL,
            Self::Transportation => TRANSPORTATION_ROBOTS_URL,
            Self::Physics => PHYSICS_ROBOTS_URL,
            Self::Sce => SCE_ROBOTS_URL,
            Self::Sse => SSE_ROBOTS_URL,
            Self::Sem => SEM_ROBOTS_URL,
            Self::Fld => FLD_ROBOTS_URL,
            Self::Wrj => WRJ_ROBOTS_URL,
            Self::Yqgdxy => YQGDXY_ROBOTS_URL,
            Self::Ase => ASE_ROBOTS_URL,
            Self::Sa => SA_ROBOTS_URL,
            Self::Hss => HSS_ROBOTS_URL,
            Self::Bme => BME_ROBOTS_URL,
            Self::Ygy => YGY_ROBOTS_URL,
            Self::Cst => CST_ROBOTS_URL,
            Self::Dept3 => DEPT3_ROBOTS_URL,
            Self::Iai => IAI_ROBOTS_URL,
        }
    }

    fn cache_directory(self) -> &'static str {
        match self {
            Self::Archive => ".buaa-cli-archive-cache",
            Self::Organizations => ".buaa-cli-organizations-cache",
            Self::Announcements => ".buaa-cli-announcements-cache",
            Self::Spoc => ".buaa-cli-spoc-cache",
            Self::Classroom => ".buaa-cli-classroom-cache",
            Self::Scse => ".buaa-cli-scse-cache",
            Self::Ic => ".buaa-cli-ic-cache",
            Self::Aviation => ".buaa-cli-aviation-cache",
            Self::Beijing => ".buaa-cli-beijing-cache",
            Self::Shenyuan => ".buaa-cli-shenyuan-cache",
            Self::H3i => ".buaa-cli-h3i-cache",
            Self::Zfai => ".buaa-cli-zfai-cache",
            Self::Iiif => ".buaa-cli-iiif-cache",
            Self::Mse => ".buaa-cli-mse-cache",
            Self::Rse => ".buaa-cli-rse-cache",
            Self::Sepe => ".buaa-cli-sepe-cache",
            Self::Math => ".buaa-cli-math-cache",
            Self::Soft => ".buaa-cli-soft-cache",
            Self::Transportation => ".buaa-cli-transportation-cache",
            Self::Physics => ".buaa-cli-physics-cache",
            Self::Sce => ".buaa-cli-sce-cache",
            Self::Sse => ".buaa-cli-sse-cache",
            Self::Sem => ".buaa-cli-sem-cache",
            Self::Fld => ".buaa-cli-fld-cache",
            Self::Wrj => ".buaa-cli-wrj-cache",
            Self::Yqgdxy => ".buaa-cli-yqgdxy-cache",
            Self::Ase => ".buaa-cli-ase-cache",
            Self::Sa => ".buaa-cli-sa-cache",
            Self::Hss => ".buaa-cli-hss-cache",
            Self::Bme => ".buaa-cli-bme-cache",
            Self::Ygy => ".buaa-cli-ygy-cache",
            Self::Cst => ".buaa-cli-cst-cache",
            Self::Dept3 => ".buaa-cli-dept3-cache",
            Self::Iai => ".buaa-cli-iai-cache",
        }
    }

    fn validate_url(self, url: &Url) -> Result<(), Error> {
        let scheme_invalid = url.scheme() != "https";
        let common_invalid = url.as_str().len() > MAX_URL
            || scheme_invalid
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.fragment().is_some();
        let allowed = match self {
            Self::Archive => {
                url.host_str() == Some("web.archive.org")
                    && (url.path() == "/cdx/search/cdx"
                        || url.path().starts_with("/web/")
                        || url.as_str() == ARCHIVE_ROBOTS_URL)
            }
            Self::Organizations => {
                url.host_str() == Some("www.buaa.edu.cn")
                    && url.query().is_none()
                    && matches!(url.path(), "/robots.txt" | "/jgsz/jxkyjg02.htm")
            }
            Self::Announcements => {
                url.host_str() == Some("news.buaa.edu.cn")
                    && url.query().is_none()
                    && announcements_path_allowed(url.path())
            }
            Self::Spoc => {
                url.host_str() == Some("spoc.buaa.edu.cn")
                    && url.query().is_none()
                    && (matches!(url.path(), "/" | "/spocnew/" | "/robots.txt")
                        || spoc_script_path_allowed(url.path()))
            }
            Self::Classroom => {
                url.host_str() == Some("classroom.msa.buaa.edu.cn")
                    && ((url.path() == "/robots.txt" && url.query().is_none())
                        || classroom_transcript_url_allowed(url)
                        || classroom_source_url_allowed(url))
            }
            Self::Scse => {
                url.host_str() == Some("scse.buaa.edu.cn")
                    && url.query().is_none()
                    && scse_path_allowed(url.path())
            }
            Self::Ic => {
                url.host_str() == Some("ic.buaa.edu.cn")
                    && url.query().is_none()
                    && ic_path_allowed(url.path())
            }
            Self::Aviation => {
                url.host_str() == Some("aviation.buaa.edu.cn")
                    && url.query().is_none()
                    && aviation_path_allowed(url.path())
            }
            Self::Beijing => {
                url.host_str() == Some("beijing.buaa.edu.cn")
                    && url.query().is_none()
                    && beijing_path_allowed(url.path())
            }
            Self::Shenyuan => {
                url.host_str() == Some("hc.buaa.edu.cn")
                    && url.query().is_none()
                    && shenyuan_path_allowed(url.path())
            }
            Self::H3i => {
                url.host_str() == Some("h3i.buaa.edu.cn")
                    && url.query().is_none()
                    && h3i_path_allowed(url.path())
            }
            Self::Zfai => {
                url.host_str() == Some("zfai.buaa.edu.cn")
                    && url.query().is_none()
                    && zfai_path_allowed(url.path())
            }
            Self::Iiif => {
                url.host_str() == Some("iiif.buaa.edu.cn")
                    && url.query().is_none()
                    && iiif_path_allowed(url.path())
            }
            Self::Mse => {
                url.host_str() == Some("mse.buaa.edu.cn")
                    && url.query().is_none()
                    && mse_path_allowed(url.path())
            }
            Self::Rse => {
                url.host_str() == Some("rse.buaa.edu.cn")
                    && url.query().is_none()
                    && matches!(url.path(), "/" | "/robots.txt")
            }
            Self::Sepe => {
                url.host_str() == Some("sepe.buaa.edu.cn")
                    && url.query().is_none()
                    && sepe_path_allowed(url.path())
            }
            Self::Math => {
                url.host_str() == Some("math.buaa.edu.cn")
                    && url.query().is_none()
                    && math_path_allowed(url.path())
            }
            Self::Soft => {
                url.host_str() == Some("soft.buaa.edu.cn")
                    && url.query().is_none()
                    && soft_path_allowed(url.path())
            }
            Self::Transportation => {
                url.host_str() == Some("transportation.buaa.edu.cn")
                    && url.query().is_none()
                    && transportation_path_allowed(url.path())
            }
            Self::Physics => {
                url.host_str() == Some("physics.buaa.edu.cn")
                    && url.query().is_none()
                    && physics_path_allowed(url.path())
            }
            Self::Sce => {
                url.host_str() == Some("sce.buaa.edu.cn")
                    && url.query().is_none()
                    && sce_path_allowed(url.path())
            }
            Self::Sse => {
                url.host_str() == Some("sse.buaa.edu.cn")
                    && url.query().is_none()
                    && sse_path_allowed(url.path())
            }
            Self::Sem => {
                url.host_str() == Some("sem.buaa.edu.cn")
                    && url.query().is_none()
                    && sem_path_allowed(url.path())
            }
            Self::Fld => {
                url.host_str() == Some("fld.buaa.edu.cn")
                    && url.query().is_none()
                    && fld_path_allowed(url.path())
            }
            Self::Wrj => {
                url.host_str() == Some("wrj.buaa.edu.cn")
                    && url.query().is_none()
                    && wrj_path_allowed(url.path())
            }
            Self::Yqgdxy => {
                url.host_str() == Some("yqgdxy.buaa.edu.cn")
                    && url.query().is_none()
                    && yqgdxy_path_allowed(url.path())
            }
            Self::Ase => {
                url.host_str() == Some("ase.buaa.edu.cn")
                    && url.query().is_none()
                    && ase_path_allowed(url.path())
            }
            Self::Sa => {
                url.host_str() == Some("www.sa.buaa.edu.cn")
                    && url.query().is_none()
                    && sa_path_allowed(url.path())
            }
            Self::Hss => {
                url.host_str() == Some("www.hss.buaa.edu.cn")
                    && url.query().is_none()
                    && hss_path_allowed(url.path())
            }
            Self::Bme => bme_url_allowed(url),
            Self::Ygy => {
                url.host_str() == Some("ygy.buaa.edu.cn")
                    && url.query().is_none()
                    && ygy_path_allowed(url.path())
            }
            Self::Cst => {
                url.host_str() == Some("cst.buaa.edu.cn")
                    && url.query().is_none()
                    && cst_path_allowed(url.path())
            }
            Self::Dept3 => {
                url.host_str() == Some("dept3.buaa.edu.cn")
                    && url.query().is_none()
                    && dept3_path_allowed(url.path())
            }
            Self::Iai => {
                url.host_str() == Some("iai.buaa.edu.cn")
                    && url.query().is_none()
                    && iai_path_allowed(url.path())
            }
        };
        if common_invalid || !allowed {
            Err(invalid_url())
        } else {
            Ok(())
        }
    }

    fn allows_missing(self, url: &Url, status: u16) -> bool {
        matches!(status, 404 | 410)
            && (url.as_str() == self.robots_url()
                || (self == Self::Archive && url.path().starts_with("/web/")))
    }

    fn has_attributed_archive_error(
        self,
        url: &Url,
        status: u16,
        headers: &BTreeMap<String, String>,
    ) -> bool {
        self == Self::Archive
            && url.path().starts_with("/web/")
            && (400..=599).contains(&status)
            && headers.contains_key("memento-datetime")
            && headers.contains_key("link")
    }

    fn cacheable(self, url: &Url, response: &Response) -> bool {
        response.status == 200
            || url.as_str() == self.robots_url()
            || self.has_attributed_archive_error(url, response.status, &response.headers)
    }

    fn valid_cached(self, url: &Url, cached: &Cached) -> bool {
        cached.status == 200
            || (matches!(cached.status, 404 | 410) && url.as_str() == self.robots_url())
            || self.has_attributed_archive_error(url, cached.status, &cached.headers)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheMode {
    Offline,
    PreferCache,
    Revalidate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    pub code: &'static str,
    pub message: &'static str,
    pub source: Option<ErrorSource>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorSource {
    /// Rust file path relative to crate root; e.g. `src/announcements.rs`.
    pub file: &'static str,
    pub line: u32,
    /// Human-readable invariant that failed.
    pub invariant: &'static str,
}

impl Error {
    pub const fn new(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            message,
            source: None,
        }
    }

    pub const fn with_source(
        code: &'static str,
        message: &'static str,
        file: &'static str,
        line: u32,
        invariant: &'static str,
    ) -> Self {
        Self {
            code,
            message,
            source: Some(ErrorSource {
                file,
                line,
                invariant,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheStatus {
    Hit,
    Miss,
    Revalidated,
}

/// Whether a response's provenance establishes that the transport observed a
/// complete fresh HTTP 200 that issued no session cookie. Only the fixed
/// official directory target establishes this today; every other profile
/// carries `Unknown`, which its unchanged plain callbacks discard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CookieAdmission {
    /// The body came from a cookie-free fresh capture or an entry written
    /// under that gate.
    CookieFree,
    /// A legacy entry captured before cookie issuance was recorded; unknown
    /// provenance is never treated as cookie-free.
    Unknown,
}

/// Bounded field-token variant of the shared security vocabulary. Each
/// maximal identifier run, plus every hyphen-separated part, is screened in
/// addition to the whole string, so a `name=value` marker inside JSON,
/// script, comment or header text is still recognized while
/// `authenticity_token`/`passwd`-style equality needles are not lost in
/// surrounding text. Known markers only; not a secrecy proof.
pub(crate) fn sensitive_text_marker(value: &str) -> bool {
    let marked = |token: &str| {
        crate::announcements::security_token(token)
            || token.split('-').any(crate::announcements::security_token)
    };
    marked(value)
        || value
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .any(marked)
}

#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
pub struct Response {
    pub url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub sha256: String,
    /// When these exact response bytes and original headers were fetched.
    pub fetched_at_unix_ms: u64,
    pub cache_status: CacheStatus,
    /// A later validation never rewrites the original fetch facts above.
    pub revalidated_at_unix_ms: Option<u64>,
    pub revalidation_status: Option<u16>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cached {
    version: u8,
    url: String,
    status: u16,
    headers: BTreeMap<String, String>,
    body_base64: String,
    sha256: String,
    fetched_at_unix_ms: u64,
    immutable: bool,
    revalidated_at_unix_ms: Option<u64>,
    revalidation_status: Option<u16>,
    // Validators may change on 304 without changing the captured headers.
    etag: Option<String>,
    last_modified: Option<String>,
}

struct Entry {
    response: Response,
    admission: CookieAdmission,
    immutable: bool,
    etag: Option<String>,
    last_modified: Option<String>,
}

pub struct ArchiveClient {
    mode: CacheMode,
    profile: SourceProfile,
    directory: File,
    #[cfg(test)]
    test_route: Option<std::net::SocketAddr>,
    #[cfg(test)]
    test_governor: Option<std::path::PathBuf>,
}

/// A fixed-origin credential consumer. The cookie cannot be passed to another
/// source or to robots; separate credential scopes never share private bodies.
pub(crate) struct ClassroomClient {
    source: ArchiveClient,
    cookie: RequestCookie,
}

struct RequestCookie {
    header: reqwest::header::HeaderValue,
    expires: Option<SystemTime>,
}

pub(crate) fn valid_session_cookie(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 16 * 1024
        && value.split(';').all(|pair| {
            let Some((name, value)) = pair.trim_matches(' ').split_once('=') else {
                return false;
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            {
                return false;
            }
            let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
                &value[1..value.len() - 1]
            } else {
                value
            };
            value.bytes().all(
                |byte| matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e),
            )
        })
}

impl ClassroomClient {
    pub(crate) fn open(
        mode: CacheMode,
        cookie: &str,
        expires: Option<SystemTime>,
    ) -> Result<Self, Error> {
        if !valid_session_cookie(cookie) {
            return Err(Error::new(
                "invalid_input",
                "classroom session input is invalid",
            ));
        }
        let mut cookie = reqwest::header::HeaderValue::from_str(cookie)
            .map_err(|_| Error::new("invalid_input", "classroom session input is invalid"))?;
        cookie.set_sensitive(true);
        let scope = hash(cookie.as_bytes());
        let home = governor::identity_home().map_err(|_| cache_error())?;
        let base = home.join(SourceProfile::Classroom.cache_directory());
        let _base = governor::open_directory(&base, true, true).map_err(|_| cache_error())?;
        let directory =
            governor::open_directory(&base.join(scope), true, true).map_err(|_| cache_error())?;
        Ok(Self {
            source: ArchiveClient {
                mode,
                profile: SourceProfile::Classroom,
                directory,
                #[cfg(test)]
                test_route: None,
                #[cfg(test)]
                test_governor: None,
            },
            cookie: RequestCookie {
                header: cookie,
                expires,
            },
        })
    }

    pub(crate) fn get<T>(
        &self,
        url: &Url,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !classroom_transcript_url_allowed(url) {
            return Err(invalid_url());
        }
        self.source.get_with_cookie(
            url,
            true,
            Some(&self.cookie),
            |_, _| false,
            move |r, _| process(r),
        )
    }

    /// Cache-first, session-isolated reads of the reviewed lesson-source
    /// APIs. A source can change; admission still runs under the same lease
    /// before the new bytes replace its cached snapshot.
    pub(crate) fn get_source<T>(
        &self,
        url: &Url,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !classroom_source_url_allowed(url) {
            return Err(invalid_url());
        }
        self.source.get_with_cookie(
            url,
            false,
            Some(&self.cookie),
            |_, _| false,
            move |r, _| process(r),
        )
    }

    /// Retain a native slide index only when its lesson and rows were admitted.
    pub(crate) fn get_ppt_index<T>(
        &self,
        url: &Url,
        persist: impl Fn(&T) -> bool,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if url.path() != CLASSROOM_PPT_PATH || !classroom_ppt_query_allowed(url) {
            return Err(invalid_url());
        }
        self.source.get_with_persistence(
            url,
            false,
            Some(&self.cookie),
            |_, _| false,
            |value, _| persist(value),
            move |response, _| process(response),
        )
    }
}

struct RequestSession<'a> {
    http: &'a Client,
    cookie: Option<&'a RequestCookie>,
}

impl ArchiveClient {
    /// Retain source/cache identity while switching the selected request's
    /// policy after cache-first reference discovery.
    pub(crate) fn with_cache_mode(mut self, mode: CacheMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn open(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Archive)
    }

    pub(crate) fn open_organizations(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Organizations)
    }

    pub(crate) fn open_announcements(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Announcements)
    }
    pub(crate) fn open_spoc(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Spoc)
    }

    pub(crate) fn open_scse(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Scse)
    }

    pub(crate) fn open_ic(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Ic)
    }

    pub(crate) fn open_aviation(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Aviation)
    }

    pub(crate) fn open_beijing(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Beijing)
    }

    pub(crate) fn open_shenyuan(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Shenyuan)
    }

    pub(crate) fn open_h3i(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::H3i)
    }

    pub(crate) fn open_zfai(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Zfai)
    }

    pub(crate) fn open_iiif(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Iiif)
    }

    pub(crate) fn open_mse(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Mse)
    }

    pub(crate) fn open_rse(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Rse)
    }

    pub(crate) fn open_sepe(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Sepe)
    }

    pub(crate) fn open_math(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Math)
    }

    pub(crate) fn open_soft(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Soft)
    }

    pub(crate) fn open_transportation(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Transportation)
    }

    pub(crate) fn open_physics(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Physics)
    }

    pub(crate) fn open_sce(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Sce)
    }

    pub(crate) fn open_sse(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Sse)
    }

    pub(crate) fn open_sem(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Sem)
    }

    pub(crate) fn open_fld(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Fld)
    }

    pub(crate) fn open_wrj(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Wrj)
    }

    pub(crate) fn open_yqgdxy(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Yqgdxy)
    }

    pub(crate) fn open_ase(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Ase)
    }

    pub(crate) fn open_sa(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Sa)
    }

    pub(crate) fn open_hss(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Hss)
    }

    pub(crate) fn open_bme(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Bme)
    }

    pub(crate) fn open_ygy(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Ygy)
    }

    pub(crate) fn open_cst(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Cst)
    }

    pub(crate) fn open_dept3(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Dept3)
    }

    pub(crate) fn open_iai(mode: CacheMode) -> Result<Self, Error> {
        Self::open_profile(mode, SourceProfile::Iai)
    }
    fn open_profile(mode: CacheMode, profile: SourceProfile) -> Result<Self, Error> {
        let home = governor::identity_home().map_err(|_| cache_error())?;
        let _home = governor::open_directory(&home, false, false).map_err(|_| cache_error())?;
        let directory = governor::open_directory(&home.join(profile.cache_directory()), true, true)
            .map_err(|_| cache_error())?;
        Ok(Self {
            mode,
            directory,
            profile,
            #[cfg(test)]
            test_route: None,
            #[cfg(test)]
            test_governor: None,
        })
    }

    /// Hermetic offline fixture. Even an offline-path regression is routed to
    /// loopback port zero and an isolated governor, never the operator/source.
    #[cfg(test)]
    pub(crate) fn open_announcements_offline_for_test(
        directory: &std::path::Path,
    ) -> Result<Self, Error> {
        Ok(Self {
            mode: CacheMode::Offline,
            profile: SourceProfile::Announcements,
            directory: governor::open_directory(directory, true, true)
                .map_err(|_| cache_error())?,
            test_route: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            test_governor: Some(directory.join("governor")),
        })
    }

    /// Process and validate a response before caching it or releasing its lease.
    pub fn get<T>(
        &self,
        url: &Url,
        immutable: bool,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get_with_archive_status(url, immutable, |_, _| false, process)
    }

    /// Allow a caller with the capture query to identify statuses describing the
    /// archived resource, before the transport applies live-service status policy.
    pub(crate) fn get_with_archive_status<T>(
        &self,
        url: &Url,
        immutable: bool,
        is_attributed_archive_status: impl Fn(u16, &BTreeMap<String, String>) -> bool,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get_with_archive_status_and_persistence(
            url,
            immutable,
            is_attributed_archive_status,
            |_, _| true,
            process,
        )
    }

    /// Same read as `get_with_archive_status`, with a caller predicate deciding
    /// whether a processed result may persist its response. A rejected capture
    /// can then report degraded evidence without retaining the inadmissible
    /// bytes as the official replay.
    pub(crate) fn get_with_archive_status_and_persistence<T>(
        &self,
        url: &Url,
        immutable: bool,
        is_attributed_archive_status: impl Fn(u16, &BTreeMap<String, String>) -> bool,
        persist: impl Fn(&T, &Response) -> bool,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get_with_persistence(
            url,
            immutable,
            None,
            is_attributed_archive_status,
            persist,
            move |r, _| process(r),
        )
    }

    /// Same read as `get`, additionally reporting whether the response's
    /// provenance establishes a cookie-free fresh capture. Only the fixed
    /// official directory target distinguishes `Unknown` today; other callers
    /// keep the plain wrappers, which discard the fact.
    pub(crate) fn get_with_admission<T>(
        &self,
        url: &Url,
        immutable: bool,
        process: impl FnOnce(&Response, CookieAdmission) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get_with_cookie(url, immutable, None, |_, _| false, process)
    }

    fn get_with_cookie<T>(
        &self,
        url: &Url,
        immutable: bool,
        cookie: Option<&RequestCookie>,
        is_attributed_archive_status: impl Fn(u16, &BTreeMap<String, String>) -> bool,
        process: impl FnOnce(&Response, CookieAdmission) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get_with_persistence(
            url,
            immutable,
            cookie,
            is_attributed_archive_status,
            |_, _| true,
            process,
        )
    }

    fn get_with_persistence<T>(
        &self,
        url: &Url,
        immutable: bool,
        cookie: Option<&RequestCookie>,
        is_attributed_archive_status: impl Fn(u16, &BTreeMap<String, String>) -> bool,
        persist: impl Fn(&T, &Response) -> bool,
        process: impl FnOnce(&Response, CookieAdmission) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.profile.validate_url(url)?;
        if cookie.is_some()
            != (self.profile == SourceProfile::Classroom
                && (classroom_transcript_url_allowed(url) || classroom_source_url_allowed(url)))
        {
            return Err(Error::new(
                "permission",
                "credential request scope is not allowed",
            ));
        }
        let cached = self.load(url)?;
        if self.mode != CacheMode::Revalidate {
            if let Some(entry) = cached {
                return process(&entry.response, entry.admission);
            }
            if self.mode == CacheMode::Offline {
                return Err(Error::new(
                    "offline_miss",
                    "archive response is not in the local cache",
                ));
            }
        }
        // No governor or reqwest construction occurs on either offline path.
        let governor = self.open_governor()?;
        let http = self.http_client()?;
        if url.as_str() != self.profile.robots_url() {
            self.check_robots(url, &governor, &http)?;
        }
        // Reload only under the lease in fetch: another process may have populated
        // this immutable URL while this process was checking robots or waiting.
        self.fetch_with_archive_status(
            url,
            immutable,
            &governor,
            RequestSession {
                http: &http,
                cookie,
            },
            is_attributed_archive_status,
            persist,
            process,
        )
    }

    #[cfg(test)]
    fn snapshot(&self, url: &Url, immutable: bool) -> Result<Response, Error> {
        self.get(url, immutable, |response| Ok(response.clone()))
    }

    fn open_governor(&self) -> Result<Governor, Error> {
        #[cfg(test)]
        match (&self.test_governor, self.test_route) {
            (Some(path), Some(address)) if address.ip().is_loopback() => {
                return Governor::isolated_for_test(path).map_err(|_| governor_error());
            }
            (None, None) => {}
            _ => return Err(governor_error()),
        }
        Governor::open().map_err(|_| governor_error())
    }

    fn http_client(&self) -> Result<Client, Error> {
        let builder = Client::builder()
            .user_agent("buaa-cli/0.1")
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .http1_only()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10));
        #[cfg(not(test))]
        let builder = builder.https_only(true);
        #[cfg(test)]
        let builder = builder.https_only(self.test_route.is_none());
        builder.build().map_err(|_| {
            Error::new(
                "transport_unavailable",
                "cannot initialize archive transport",
            )
        })
    }

    fn check_robots(&self, target: &Url, governor: &Governor, http: &Client) -> Result<(), Error> {
        let url = Url::parse(self.profile.robots_url()).map_err(|_| invalid_url())?;
        let now = unix_ms()?;
        let cached = self.load(&url)?;
        if let Some(entry) = cached.filter(|entry| fresh_robots(&entry.response, now)) {
            return Self::robots_decision(&entry.response, target);
        }
        // Cache a valid disallow policy too; denial must not cause repeat reads.
        self.fetch(&url, false, governor, http, |response| {
            Ok(Self::robots_decision(response, target))
        })?
    }

    fn robots_decision(response: &Response, target: &Url) -> Result<(), Error> {
        match response.status {
            404 | 410 => Ok(()),
            200 => {
                let body = std::str::from_utf8(&response.body).map_err(|_| {
                    Error::new("robots_invalid", "robots policy cannot be interpreted")
                })?;
                if robotstxt::DefaultMatcher::default().one_agent_allowed_by_robots(
                    body,
                    "buaa-cli",
                    target.as_str(),
                ) {
                    Ok(())
                } else {
                    Err(Error::new(
                        "robots_denied",
                        "robots policy disallows this request",
                    ))
                }
            }
            _ => Err(Error::new(
                "robots_unavailable",
                "robots policy is unavailable",
            )),
        }
    }

    fn fetch<T>(
        &self,
        url: &Url,
        immutable: bool,
        governor: &Governor,
        http: &Client,
        process: impl FnOnce(&Response) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.fetch_with_archive_status(
            url,
            immutable,
            governor,
            RequestSession { http, cookie: None },
            |_, _| false,
            |_, _| true,
            move |r, _| process(r),
        )
    }

    fn fetch_with_archive_status<T>(
        &self,
        url: &Url,
        immutable: bool,
        governor: &Governor,
        session: RequestSession<'_>,
        is_attributed_archive_status: impl Fn(u16, &BTreeMap<String, String>) -> bool,
        persist: impl Fn(&T, &Response) -> bool,
        process: impl FnOnce(&Response, CookieAdmission) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut lease = acquire(governor)?;
        let cached = match self.load(url) {
            Ok(value) => value,
            Err(error) => {
                lease
                    .finish_without_request()
                    .map_err(|_| governor_error())?;
                return Err(error);
            }
        };
        let request_url = self.request_url(url);
        let mut request = session
            .http
            .get(request_url)
            .header("Accept-Encoding", "identity");
        if let Some(cookie) = session.cookie {
            request = request
                .header(reqwest::header::COOKIE, &cookie.header)
                .header(reqwest::header::ACCEPT, "application/json");
        }
        // An entry whose cookie admission is unknown cannot supply validators:
        // revalidation must observe a complete fresh 200, so a legacy entry
        // is never re-promoted by a conditional 304.
        if let Some(entry) = cached.as_ref().filter(|entry| {
            !organizations_target(self, url) || entry.admission != CookieAdmission::Unknown
        }) {
            if let Some(etag) = &entry.etag {
                request = request.header("If-None-Match", etag);
            }
            if let Some(last_modified) = &entry.last_modified {
                request = request.header("If-Modified-Since", last_modified);
            }
        }
        if session.cookie.is_some_and(|cookie| {
            cookie
                .expires
                .is_some_and(|expiry| expiry <= SystemTime::now())
        }) {
            lease
                .finish_without_request()
                .map_err(|_| governor_error())?;
            return Err(Error::new(
                "unavailable",
                "Stored classroom cookie expired before transmission; deliberate authentication is required.",
            ));
        }
        enum StartAttempt {
            CredentialExpired,
            Sent(Result<reqwest::blocking::Response, reqwest::Error>),
        }
        let started = lease.start_request(|| {
            if session.cookie.is_some_and(|cookie| {
                cookie
                    .expires
                    .is_some_and(|expiry| expiry <= SystemTime::now())
            }) {
                StartAttempt::CredentialExpired
            } else {
                StartAttempt::Sent(request.send())
            }
        });
        let mut raw = match started {
            Ok(StartAttempt::Sent(Ok(response))) => response,
            Ok(StartAttempt::CredentialExpired) => {
                lease
                    .finish_without_request()
                    .map_err(|_| governor_error())?;
                return Err(Error::new(
                    "unavailable",
                    "Stored classroom cookie expired before transmission; deliberate authentication is required.",
                ));
            }
            Ok(StartAttempt::Sent(Err(_))) => {
                lease
                    .finish(Outcome::NetworkFailure)
                    .map_err(|_| governor_error())?;
                return Err(network_error());
            }
            Err(governor::FollowupError::Governor(reason)) => return Err(governor_denial(&reason)),
        };
        // A server-directed 3xx on the session-bound transcript read is
        // answered by hand: anonymous adapters and every other classroom
        // route keep refusing redirects outright. A followed target must
        // stay HTTPS, on the request's own host and port, carry no
        // credentials or fragment, remain inside the reviewed transcript
        // URL scope, and keep the selected lesson identity. The session
        // cookie is replayed only to such a target; anonymous landing or
        // login hops are never followed. Only redirect hops enter the loop:
        // each hop's headers and bounded body are reviewed before any next
        // send, so a challenge, an authentication refusal, a robots denial
        // or a credential echo ends the chain instead of being overwritten
        // by a final 200. Cookies issued anywhere in the chain stay in a
        // bounded invocation-only guard that also screens the terminal
        // response before it is processed, projected or persisted. The
        // retained response keeps the request URL as its identity so an
        // unreviewed redirect target never enters the cache or output.
        let mut redirect_hops = 0usize;
        let mut redirect_cooldown = false;
        let mut redirect_issue: Option<(u16, bool, RedirectIssue)> = None;
        let mut issued = IssuedCookies::new();
        let mut current = url.clone();
        while session.cookie.is_some()
            && self.profile == SourceProfile::Classroom
            && classroom_transcript_url_allowed(url)
            && redirect_hops < MAX_TRANSCRIPT_REDIRECTS
            && matches!(raw.status().as_u16(), 301 | 302 | 303 | 307 | 308)
        {
            let hop_status = raw.status().as_u16();
            let hop_challenge = raw
                .headers()
                .iter()
                .any(|(name, value)| challenge_header(name.as_str(), value.as_bytes()));
            if lease
                .observe_http_many(
                    hop_status,
                    raw.headers()
                        .get_all("retry-after")
                        .iter()
                        .map(|value| value.to_str().ok()),
                    hop_challenge,
                )
                .is_err()
            {
                drop(raw);
                return Err(governor_error());
            }
            // Every Set-Cookie field on this hop joins the chain-wide guard.
            // An undecodable field or an overflow means the guard can no
            // longer prove its echo screen, so the chain must refuse.
            for value in raw.headers().get_all(reqwest::header::SET_COOKIE) {
                issued.absorb(value.to_str().ok());
            }
            // A redirect has exactly one decodable Location. Multiple
            // Locations are indeterminate: choosing one would silently skip
            // a refused target.
            let mut locations = raw.headers().get_all("location").iter();
            let next = match (locations.next(), locations.next()) {
                (None, _) => break,
                (Some(_), Some(_)) => {
                    redirect_issue =
                        Some((hop_status, hop_challenge, RedirectIssue::AmbiguousLocation));
                    break;
                }
                (Some(value), None) => {
                    let parsed = value
                        .to_str()
                        .ok()
                        .and_then(|location| current.join(location).ok());
                    match parsed {
                        Some(target)
                            if target.scheme() == "https"
                                && target.host_str() == url.host_str()
                                && target.port_or_known_default()
                                    == url.port_or_known_default()
                                && target.username().is_empty()
                                && target.password().is_none()
                                && target.fragment().is_none()
                                && target != current
                                && classroom_transcript_url_allowed(&target)
                                && transcript_sub_id(&target) == transcript_sub_id(url) =>
                        {
                            target
                        }
                        _ => {
                            redirect_issue =
                                Some((hop_status, hop_challenge, RedirectIssue::Target));
                            break;
                        }
                    }
                }
            };
            let hop_body = match read_bounded_body(&mut raw, MAX_REDIRECT_BODY) {
                Ok(body) => body,
                Err(error) => {
                    let network_failure =
                        matches!(error.code, "network_error" | "body_limit");
                    drop(raw);
                    lease
                        .finish(Outcome::Http {
                            status: hop_status,
                            retry_after: None,
                            challenge: hop_challenge,
                            network_failure,
                        })
                        .map_err(|_| governor_error())?;
                    return Err(error);
                }
            };
            // Never adopt or retransmit an issued cookie. The hop's body and
            // retained metadata are screened for every carrier the chain has
            // collected so far; an overflowed guard cannot prove the screen.
            if issued.overflowed()
                || issued.echoed(&hop_body)
                || raw.headers().iter().any(|(name, value)| {
                    name != reqwest::header::SET_COOKIE
                        && (issued.echoed(name.as_str().as_bytes())
                            || issued.echoed(value.as_bytes()))
                })
            {
                redirect_issue =
                    Some((hop_status, hop_challenge, RedirectIssue::CredentialEcho));
                break;
            }
            // Challenge headers are observed facts. The body is classified by
            // the real application envelope: a refused session is a real
            // authentication signal; indeterminate bytes are refused with an
            // unknown classification, never reported as a challenge.
            if hop_challenge {
                redirect_issue = Some((hop_status, hop_challenge, RedirectIssue::Challenge));
                break;
            }
            match crate::recordings::subtitles::review_redirect_body(&hop_body) {
                crate::recordings::subtitles::RedirectBodyReview::Empty
                | crate::recordings::subtitles::RedirectBodyReview::Admitted => {}
                crate::recordings::subtitles::RedirectBodyReview::SessionRefused => {
                    redirect_issue =
                        Some((hop_status, hop_challenge, RedirectIssue::AuthRefusal));
                    break;
                }
                crate::recordings::subtitles::RedirectBodyReview::Indeterminate => {
                    redirect_issue =
                        Some((hop_status, hop_challenge, RedirectIssue::Unreviewable));
                    break;
                }
            }
            let reservation = match lease.reserve_followup() {
                Ok(reservation) => reservation,
                Err(governor::FollowupError::Governor(reason)) => {
                    return Err(governor_denial(&reason));
                }
            };
            if !reservation.cooldown_wait.is_zero() {
                redirect_cooldown = true;
                break;
            }
            // Each followed hop is independently admitted by the already
            // loaded robots policy. This reuses the cached response under the
            // existing lease; it never fetches robots again or re-enters the
            // governor lock.
            let robots_url = Url::parse(self.profile.robots_url()).map_err(|_| invalid_url())?;
            let robots = self.load(&robots_url)?;
            let decision = match robots {
                Some(entry) => Self::robots_decision(&entry.response, &next),
                None => Err(Error::new(
                    "robots_unavailable",
                    "robots policy is unavailable",
                )),
            };
            if let Err(error) = decision {
                drop(raw);
                lease
                    .finish_without_request()
                    .map_err(|_| governor_error())?;
                return Err(error);
            }
            // A server-directed redirect continues the request the server
            // already answered; the reserved slot keeps pacing honest for
            // later acquisitions without sleeping mid-chain.
            drop(raw);
            let scoped = session.cookie;
            let started = lease.start_request(|| {
                if scoped
                    .is_some_and(|cookie| {
                        cookie
                            .expires
                            .is_some_and(|expiry| expiry <= SystemTime::now())
                    })
                {
                    return StartAttempt::CredentialExpired;
                }
                let mut followup = session
                    .http
                    .get(self.request_url(&next))
                    .header("Accept-Encoding", "identity");
                if let Some(cookie) = scoped {
                    followup = followup
                        .header(reqwest::header::COOKIE, &cookie.header)
                        .header(reqwest::header::ACCEPT, "application/json");
                }
                StartAttempt::Sent(followup.send())
            });
            match started {
                Ok(StartAttempt::Sent(Ok(response))) => raw = response,
                Ok(StartAttempt::CredentialExpired) => {
                    lease
                        .finish_without_request()
                        .map_err(|_| governor_error())?;
                    return Err(Error::new(
                        "unavailable",
                        "Stored classroom cookie expired before transmission; deliberate authentication is required.",
                    ));
                }
                Ok(StartAttempt::Sent(Err(_))) => {
                    lease
                        .finish(Outcome::NetworkFailure)
                        .map_err(|_| governor_error())?;
                    return Err(network_error());
                }
                Err(governor::FollowupError::Governor(reason)) => {
                    return Err(governor_denial(&reason));
                }
            }
            current = next;
            redirect_hops += 1;
        }
        let status = raw.status().as_u16();
        let retry_after = raw
            .headers()
            .get_all("retry-after")
            .iter()
            .find_map(|value| value.to_str().ok())
            .map(str::to_owned);
        // Observe challenge facts before filtering retained metadata. Header
        // values remain private; only the safety decision survives filtering.
        let challenge = raw
            .headers()
            .iter()
            .any(|(name, value)| challenge_header(name.as_str(), value.as_bytes()));
        // A refused chain ends with the outcome its refusal earned. Only a
        // real challenge or authentication refusal reports challenge=true;
        // indeterminate hops keep an unknown classification.
        if let Some((hop_status, hop_challenge, issue)) = redirect_issue {
            let refused_session = matches!(
                issue,
                RedirectIssue::Challenge | RedirectIssue::AuthRefusal | RedirectIssue::Target
            );
            let error = match issue {
                RedirectIssue::Challenge
                | RedirectIssue::AuthRefusal
                | RedirectIssue::Target => Error::new(
                    "auth_latched",
                    "classroom session requires deliberate safety review",
                ),
                RedirectIssue::AmbiguousLocation
                | RedirectIssue::CredentialEcho
                | RedirectIssue::Unreviewable => Error::new(
                    "unavailable",
                    "classroom transcript redirect cannot be reviewed",
                ),
            };
            drop(raw);
            lease
                .finish(Outcome::Http {
                    status: hop_status,
                    retry_after: None,
                    challenge: refused_session || hop_challenge,
                    network_failure: false,
                })
                .map_err(|_| governor_error())?;
            return Err(error);
        }
        if redirect_cooldown {
            drop(raw);
            lease
                .finish(Outcome::Http {
                    status,
                    retry_after: retry_after.as_deref(),
                    challenge,
                    network_failure: false,
                })
                .map_err(|_| governor_error())?;
            return Err(Error::new(
                "cooldown",
                "public source requested a request cooldown",
            ));
        }
        let directory_cookie_issued =
            organizations_target(self, url) && issues_session_cookie(raw.headers());
        let mut attributed_archive_status = false;
        let mut directory_metadata_marked = false;
        let mut observation_failed = false;
        let mut body_complete = false;
        let body_budget =
            if self.profile == SourceProfile::Classroom && classroom_transcript_url_allowed(url) {
                crate::recordings::subtitles::MAX_BODY
            } else {
                MAX_BODY
            };
        let result = (|| {
            let header_result = collect_headers(raw.headers());
            attributed_archive_status = header_result.as_ref().is_ok_and(|headers| {
                (400..=599).contains(&status)
                    && !challenge
                    && is_attributed_archive_status(status, headers)
            });
            if !attributed_archive_status
                && lease
                    .observe_http_many(
                        status,
                        raw.headers()
                            .get_all("retry-after")
                            .iter()
                            .map(|value| value.to_str().ok()),
                        challenge,
                    )
                    .is_err()
            {
                observation_failed = true;
                return Err(governor_error());
            }
            let headers = header_result?;
            // Cookies issued during the chain join the terminal response's
            // own declarations in the invocation-only guard. Raw header bytes
            // (including the retained projection below) are screened before
            // any merge, output projection or persistence can carry them.
            if session.cookie.is_some()
                && classroom_transcript_url_allowed(url)
                && (!issued.values.is_empty() || issues_session_cookie(raw.headers()))
            {
                for value in raw.headers().get_all(reqwest::header::SET_COOKIE) {
                    issued.absorb(value.to_str().ok());
                }
                if issued.overflowed()
                    || raw
                        .headers()
                        .iter()
                        .any(|(name, value)| {
                            name != reqwest::header::SET_COOKIE
                                && (issued.echoed(name.as_str().as_bytes())
                                    || issued.echoed(value.as_bytes()))
                        })
                    || headers.iter().any(|(name, value)| {
                        issued.echoed(name.as_bytes()) || issued.echoed(value.as_bytes())
                    })
                {
                    return Err(Error::new(
                        "unavailable",
                        "classroom transcript response metadata echoes an issued credential",
                    ));
                }
            }
            if challenge || (!attributed_archive_status && matches!(status, 401 | 403)) {
                return Err(Error::new(
                    "safety_latched",
                    "public source access was rejected; explicit safety review is required",
                ));
            }
            if !attributed_archive_status && status == 429 {
                return Err(Error::new(
                    "cooldown",
                    "public source requested a request cooldown",
                ));
            }
            if (300..400).contains(&status) && status != 304 {
                return Err(Error::new(
                    "redirect_refused",
                    "public source redirects are not followed",
                ));
            }
            let missing_response = self.profile.allows_missing(url, status);
            if status != 200 && status != 304 && !missing_response && !attributed_archive_status {
                return Err(Error::new(
                    "http_rejected",
                    "public source returned an unsupported HTTP status",
                ));
            }
            // The fixed official directory target must never retain a
            // cookie-issuing response; collect_headers drops Set-Cookie, so the
            // raw headers are the only place issuance can still be observed.
            // Issuance is refused before process and save, and is not a
            // challenge or retry.
            if directory_cookie_issued {
                return Err(Error::new(
                    "unavailable",
                    "official organization directory unexpectedly issued a session cookie",
                ));
            }
            // Retained metadata (MIME parameters, validators) is projected
            // into output and persisted for this target; screen known field
            // markers in names and values before any merge or save. Screen
            // the raw header list rather than the retained whitelist: a
            // marker-bearing header the directory never keeps (for example
            // X-CSRF-Token) is still sensitive response metadata.
            if organizations_target(self, url)
                && raw.headers().iter().any(|(name, value)| {
                    sensitive_text_marker(name.as_str())
                        || value.to_str().map(sensitive_text_marker).unwrap_or(true)
                })
            {
                directory_metadata_marked = true;
                return Err(Error::new(
                    "unavailable",
                    "official organization directory returned sensitive response metadata",
                ));
            }
            for encoding in raw.headers().get_all("content-encoding") {
                if !encoding.as_bytes().eq_ignore_ascii_case(b"identity") {
                    return Err(Error::new(
                        "unsupported_encoding",
                        "public source content encoding is not supported",
                    ));
                }
            }
            if raw
                .content_length()
                .is_some_and(|length| length > body_budget as u64)
            {
                return Err(body_limit());
            }
            let mut body = Vec::new();
            raw.by_ref()
                .take(body_budget as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|_| network_error())?;
            if body.len() > body_budget {
                return Err(body_limit());
            }
            body_complete = true;
            // The final body (and its decoded JSON projection) must not echo
            // any credential issued during the chain before it is processed,
            // output or persisted under the request URL.
            if !issued.values.is_empty() && issued.echoed(&body) {
                return Err(Error::new(
                    "unavailable",
                    "classroom transcript response echoes an issued credential",
                ));
            }
            // Validate fresh metadata before retained immutable headers can
            // hide MIME drift. Cached output repeats the same admission policy.
            if status == 200 {
                let content_type = headers.get("content-type").map(String::as_str);
                match self.profile {
                    SourceProfile::Classroom if classroom_transcript_url_allowed(url) => {
                        crate::recordings::subtitles::validate_http_metadata(
                            status,
                            content_type,
                            body.len(),
                        )?;
                        crate::recordings::subtitles::validate_http_application(&body)?;
                    }
                    SourceProfile::Spoc if spoc_script_path_allowed(url.path()) => {
                        crate::spoc::validate_script(status, content_type, body.len())?;
                    }
                    SourceProfile::Scse | SourceProfile::Sce
                        if cms_pdf_path_allowed(url.path()) =>
                    {
                        crate::announcements::viewer::validate_document_mime(content_type)?;
                        crate::announcements::viewer::validate_document_body(&body)?;
                    }
                    _ => {}
                }
            }
            let now = unix_ms()?;
            let mut entry = if status == 304 {
                let mut entry = cached.ok_or_else(|| {
                    Error::new(
                        "invalid_304",
                        "public source returned not-modified without a valid cached response",
                    )
                })?;
                if organizations_target(self, url) && entry.admission == CookieAdmission::Unknown {
                    return Err(Error::new(
                        "invalid_304",
                        "public source returned not-modified without a verifiable cached response",
                    ));
                }
                entry.immutable |= immutable;
                entry.response.revalidated_at_unix_ms = Some(now);
                entry.response.revalidation_status = Some(status);
                update_validators(&mut entry, &headers);
                entry
            } else {
                let hash = hash(&body);
                match cached {
                    Some(mut entry)
                        if !organizations_target(self, url) && (immutable || entry.immutable) =>
                    {
                        if entry.response.sha256 != hash
                            || entry.response.body != body
                            || entry.response.status != status
                            || ["memento-datetime", "link"]
                                .iter()
                                .any(|name| entry.response.headers.get(*name) != headers.get(*name))
                        {
                            return Err(Error::new(
                                "immutable_conflict",
                                "archive bytes or attribution conflict with the retained immutable capture",
                            ));
                        }
                        entry.immutable = true;
                        entry.response.revalidated_at_unix_ms = Some(now);
                        entry.response.revalidation_status = Some(status);
                        entry.etag = headers.get("etag").cloned();
                        entry.last_modified = headers.get("last-modified").cloned();
                        entry
                    }
                    previous => Entry {
                        etag: headers.get("etag").cloned(),
                        last_modified: headers.get("last-modified").cloned(),
                        immutable,
                        // Fresh bytes reached here after the directory gate
                        // above refused Set-Cookie for the one distinguished
                        // target; every other target does not distinguish.
                        admission: if organizations_target(self, url) {
                            CookieAdmission::CookieFree
                        } else {
                            CookieAdmission::Unknown
                        },
                        response: Response {
                            url: url.as_str().to_owned(),
                            status,
                            headers,
                            body,
                            sha256: hash,
                            fetched_at_unix_ms: now,
                            // A legacy entry whose admission is unknown cannot
                            // revalidate for the directory target: the fresh
                            // response is a new capture, not a revalidation of
                            // inadmissible provenance.
                            cache_status: if previous.is_some()
                                && (!organizations_target(self, url)
                                    || previous.as_ref().is_some_and(|entry| {
                                        entry.admission != CookieAdmission::Unknown
                                    })) {
                                CacheStatus::Revalidated
                            } else {
                                CacheStatus::Miss
                            },
                            revalidated_at_unix_ms: None,
                            revalidation_status: None,
                        },
                    },
                }
            };
            if entry.response.revalidated_at_unix_ms.is_some() {
                entry.response.cache_status = CacheStatus::Revalidated;
            }
            let response = &entry.response;
            let processed = process(response, entry.admission)?;
            // An unattributed replay 404/410 is an archive gap, not immutable
            // captured content. Return its facts without persisting the gap.
            if self.profile.cacheable(url, response) && persist(&processed, response) {
                self.save(&entry)?;
            }
            Ok(processed)
        })();
        let network_failure = result
            .as_ref()
            .is_err_and(|error| matches!(error.code, "network_error" | "body_limit"))
            || (status == 200
                && !body_complete
                && !challenge
                && !directory_cookie_issued
                && !directory_metadata_marked);
        // A session is rejected by what the response actually is, not by the
        // transport's content label: the classroom platform serves its native
        // transcript envelope with an HTML content type, and an HTML sign-in
        // page still fails the reviewed envelope admission below.
        let session_rejected = session.cookie.is_some()
            && result.as_ref().is_err_and(|error| {
                matches!(error.code, "auth_latched" | "redirect_refused")
                    // A session-bound response whose content cannot be read
                    // cannot confirm the session either. The session status
                    // stays visible instead of hiding behind an incidental
                    // encoding refusal.
                    || (error.code == "unsupported_encoding"
                        && self.profile == SourceProfile::Classroom
                        && classroom_transcript_url_allowed(url))
            });
        // A validated Memento error status belongs to the archived resource, not
        // the current source. The independent challenge/body facts still apply.
        // Dropping an unread response cancels it before releasing shared ownership.
        // A failed safety-state write keeps the reservation pending; otherwise
        // every response is durably settled after cancellation.
        drop(raw);
        if observation_failed {
            // The safety observation itself was not durably recorded. Keep
            // the pending reservation for explicit offline investigation.
            return Err(governor_error());
        }
        let finished = if attributed_archive_status {
            lease.finish_attributed_archive_status(status, challenge, network_failure)
        } else {
            lease.finish(Outcome::Http {
                status,
                retry_after: retry_after.as_deref(),
                challenge: challenge || session_rejected,
                network_failure,
            })
        };
        finished.map_err(|_| governor_error())?;
        if session_rejected {
            return Err(Error::new(
                "auth_latched",
                "classroom session requires deliberate safety review",
            ));
        }
        result
    }

    fn request_url(&self, url: &Url) -> Url {
        #[cfg(test)]
        if let Some(address) = self.test_route {
            let mut routed = url.clone();
            routed.set_scheme("http").expect("test HTTP scheme");
            routed
                .set_host(Some(&address.ip().to_string()))
                .expect("test loopback host");
            routed
                .set_port(Some(address.port()))
                .expect("test loopback port");
            return routed;
        }
        url.clone()
    }

    fn validate_directory(&self) -> Result<(), Error> {
        let metadata = self.directory.metadata().map_err(|_| cache_error())?;
        // SAFETY: geteuid has no preconditions.
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(cache_error());
        }
        Ok(())
    }

    fn load(&self, url: &Url) -> Result<Option<Entry>, Error> {
        if organizations_target(self, url) {
            // A current entry's presence is authoritative even when corrupt;
            // never hide its failure by silently falling back to a legacy one.
            if let Some(entry) = self.load_file(
                url,
                &admission_cache_name(url),
                2,
                CookieAdmission::CookieFree,
            )? {
                return Ok(Some(entry));
            }
            return self.load_file(url, &cache_name(url), 1, CookieAdmission::Unknown);
        }
        self.load_file(url, &cache_name(url), 1, CookieAdmission::Unknown)
    }

    fn load_file(
        &self,
        url: &Url,
        name: &str,
        expected_version: u8,
        admission: CookieAdmission,
    ) -> Result<Option<Entry>, Error> {
        self.validate_directory()?;
        let file = match governor::open_child(&self.directory, name, libc::O_RDONLY) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(cache_error()),
        };
        governor::validate_private_file(&file).map_err(|_| cache_error())?;
        let mut bytes = Vec::new();
        file.take(MAX_CACHE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| cache_error())?;
        if bytes.len() as u64 > MAX_CACHE_BYTES {
            return Err(corrupt_cache());
        }
        let cached: Cached = serde_json::from_slice(&bytes).map_err(|_| corrupt_cache())?;
        if cached.version != expected_version
            || cached.url != url.as_str()
            || !self.profile.valid_cached(url, &cached)
            || cached.body_base64.len() > MAX_BODY.div_ceil(3) * 4
            || cached
                .headers
                .iter()
                .any(|(key, value)| !HEADERS.contains(&key.as_str()) || !valid_header(value))
            || cached
                .headers
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>()
                > MAX_HEADERS
            || cached
                .etag
                .as_ref()
                .is_some_and(|value| !valid_header(value))
            || cached
                .last_modified
                .as_ref()
                .is_some_and(|value| !valid_header(value))
            || cached.revalidated_at_unix_ms.is_some() != cached.revalidation_status.is_some()
            || cached.revalidation_status.is_some_and(|status| {
                !(matches!(status, 200 | 304 | 404 | 410)
                    || (status == cached.status
                        && self
                            .profile
                            .has_attributed_archive_error(url, status, &cached.headers)))
            })
        {
            return Err(corrupt_cache());
        }
        let body = STANDARD
            .decode(&cached.body_base64)
            .map_err(|_| corrupt_cache())?;
        if body.len() > MAX_BODY || hash(&body) != cached.sha256 {
            return Err(corrupt_cache());
        }
        Ok(Some(Entry {
            immutable: cached.immutable,
            etag: cached.etag,
            last_modified: cached.last_modified,
            admission,
            response: Response {
                url: cached.url,
                status: cached.status,
                headers: cached.headers,
                body,
                sha256: cached.sha256,
                fetched_at_unix_ms: cached.fetched_at_unix_ms,
                cache_status: CacheStatus::Hit,
                revalidated_at_unix_ms: cached.revalidated_at_unix_ms,
                revalidation_status: cached.revalidation_status,
            },
        }))
    }
    /// Verify that a decoded resume cursor was issued for exactly this query
    /// identity (url/from/to/limit). A missing or mismatched binding is
    /// fail-closed: the cursor may only continue the query that minted it.
    pub(crate) fn verify_cursor_scope(&self, cursor: &str, identity: &str) -> Result<(), Error> {
        self.validate_directory()?;
        let file = governor::open_child(&self.directory, CURSOR_SCOPE_FILE, libc::O_RDONLY)
            .map_err(|_| cache_error())?;
        governor::validate_private_file(&file).map_err(|_| cache_error())?;
        let mut bytes = Vec::new();
        file.take(MAX_CURSOR_SCOPE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| cache_error())?;
        if bytes.len() > MAX_CURSOR_SCOPE_BYTES {
            return Err(corrupt_cache());
        }
        let scope: CursorScope = serde_json::from_slice(&bytes).map_err(|_| corrupt_cache())?;
        if scope.version != 1 || scope.entries.len() > MAX_CURSOR_SCOPE_ENTRIES {
            return Err(corrupt_cache());
        }
        match scope.entries.get(&hash(cursor.as_bytes())) {
            Some(value) if *value == hash(identity.as_bytes()) => Ok(()),
            _ => Err(Error::new(
                "cursor_scope_mismatch",
                "resume cursor does not bind to this query scope; start a fresh lookup",
            )),
        }
    }

    /// Record that a decoded resume cursor was issued for this query identity.
    pub(crate) fn record_cursor_scope(&self, cursor: &str, identity: &str) -> Result<(), Error> {
        self.validate_directory()?;
        let mut scope =
            match governor::open_child(&self.directory, CURSOR_SCOPE_FILE, libc::O_RDONLY) {
                Ok(file) => {
                    governor::validate_private_file(&file).map_err(|_| cache_error())?;
                    let mut bytes = Vec::new();
                    file.take(MAX_CURSOR_SCOPE_BYTES as u64 + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|_| cache_error())?;
                    if bytes.len() > MAX_CURSOR_SCOPE_BYTES {
                        return Err(corrupt_cache());
                    }
                    let scope: CursorScope =
                        serde_json::from_slice(&bytes).map_err(|_| corrupt_cache())?;
                    if scope.version != 1 || scope.entries.len() > MAX_CURSOR_SCOPE_ENTRIES {
                        return Err(corrupt_cache());
                    }
                    scope
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => CursorScope {
                    version: 1,
                    entries: BTreeMap::new(),
                },
                Err(_) => return Err(cache_error()),
            };
        if scope.entries.len() >= MAX_CURSOR_SCOPE_ENTRIES {
            // A full registry evicts every prior binding. Evicted cursors
            // fail verify with cursor_scope_mismatch (the intended
            // fail-closed outcome), and the persisted map stays at the cap.
            scope.entries.clear();
        }
        scope
            .entries
            .insert(hash(cursor.as_bytes()), hash(identity.as_bytes()));
        let (temporary_name, mut temporary) =
            governor::create_temporary(&self.directory).map_err(|_| cache_error())?;
        let result = (|| {
            governor::validate_private_file(&temporary).map_err(|_| cache_error())?;
            serde_json::to_writer(&mut temporary, &scope).map_err(|_| cache_error())?;
            temporary.write_all(b"\n").map_err(|_| cache_error())?;
            temporary.sync_all().map_err(|_| cache_error())?;
            let name = CString::new(CURSOR_SCOPE_FILE).map_err(|_| cache_error())?;
            // SAFETY: both names are live single components in the pinned directory.
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    temporary_name.as_ptr(),
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(cache_error());
            }
            self.directory.sync_all().map_err(|_| cache_error())
        })();
        if result.is_err() {
            // SAFETY: this is our exclusively created temporary, not caller input.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), temporary_name.as_ptr(), 0) };
        }
        result
    }

    fn save(&self, entry: &Entry) -> Result<(), Error> {
        self.validate_directory()?;
        let url = Url::parse(&entry.response.url).map_err(|_| invalid_url())?;
        // The new directory capture never overwrites its legacy file.
        let qualified = organizations_target(self, &url);
        if qualified && entry.admission != CookieAdmission::CookieFree {
            return Err(cache_error());
        }
        let name = if qualified {
            admission_cache_name(&url)
        } else {
            cache_name(&url)
        };
        match governor::open_child(&self.directory, &name, libc::O_RDONLY) {
            Ok(existing) => {
                governor::validate_private_file(&existing).map_err(|_| cache_error())?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(cache_error()),
        }
        // Borrow metadata; only base64 expands the body, never a JSON byte array.
        #[derive(Serialize)]
        struct Stored<'a> {
            version: u8,
            url: &'a str,
            status: u16,
            headers: &'a BTreeMap<String, String>,
            body_base64: String,
            sha256: &'a str,
            fetched_at_unix_ms: u64,
            immutable: bool,
            revalidated_at_unix_ms: Option<u64>,
            revalidation_status: Option<u16>,
            etag: &'a Option<String>,
            last_modified: &'a Option<String>,
        }
        let response = &entry.response;
        let cached = Stored {
            version: if qualified { 2 } else { 1 },
            url: &response.url,
            status: response.status,
            headers: &response.headers,
            body_base64: STANDARD.encode(&response.body),
            sha256: &response.sha256,
            fetched_at_unix_ms: response.fetched_at_unix_ms,
            immutable: entry.immutable,
            revalidated_at_unix_ms: response.revalidated_at_unix_ms,
            revalidation_status: response.revalidation_status,
            etag: &entry.etag,
            last_modified: &entry.last_modified,
        };
        let (temporary_name, mut temporary) =
            governor::create_temporary(&self.directory).map_err(|_| cache_error())?;
        let result = (|| {
            governor::validate_private_file(&temporary).map_err(|_| cache_error())?;
            serde_json::to_writer(&mut temporary, &cached).map_err(|_| cache_error())?;
            temporary.write_all(b"\n").map_err(|_| cache_error())?;
            temporary.sync_all().map_err(|_| cache_error())?;
            let name = CString::new(name).map_err(|_| cache_error())?;
            // SAFETY: both names are live single components in the pinned directory.
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    temporary_name.as_ptr(),
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(cache_error());
            }
            self.directory.sync_all().map_err(|_| cache_error())
        })();
        if result.is_err() {
            // SAFETY: this is our exclusively created temporary, not caller input.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), temporary_name.as_ptr(), 0) };
        }
        result
    }
}

const CURSOR_SCOPE_FILE: &str = "cursor-scope.json";
const MAX_CURSOR_SCOPE_BYTES: usize = 64 * 1024;
const MAX_CURSOR_SCOPE_ENTRIES: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorScope {
    version: u8,
    entries: BTreeMap<String, String>,
}

pub(crate) fn acquire(governor: &Governor) -> Result<RequestLease<'_>, Error> {
    acquire_kind(governor, RequestKind::Interactive)
}

pub(crate) fn acquire_kind(
    governor: &Governor,
    kind: RequestKind,
) -> Result<RequestLease<'_>, Error> {
    let status = governor.status().map_err(|_| governor_error())?;
    if !status.cooldown_wait.is_zero() {
        return Err(Error::new(
            "cooldown",
            "shared request cooldown has not elapsed",
        ));
    }
    if status.request_wait > Duration::from_secs(30) {
        return Err(Error::new(
            "request_gap",
            "shared request interval exceeds the bounded wait",
        ));
    }
    if !status.request_wait.is_zero() {
        std::thread::sleep(status.request_wait);
    }
    // Exactly one attempt after at most one gap sleep. A competing owner is never
    // treated as a request gap, retried, or bypassed.
    governor
        .try_acquire(kind)
        .map_err(|reason| governor_denial(&reason))
}

/// Translate a governor refusal into a refusal that names the next step.
/// The generic message used to hide the difference between a latched
/// account, a cooldown, a scheduling gap and a missing one-shot
/// authorization, so an operator could not tell which action was required.
fn governor_denial(reason: &str) -> Error {
    if reason.contains("explicit one-shot user authorization") {
        return Error::new(
            "authorization_required",
            "no authentication attempt is armed; run the explicit resume first, then invoke the online command once",
        );
    }
    if reason.contains("safety is latched") {
        return Error::new(
            "safety_latched",
            "shared request safety is latched; run the explicit resume before the next attempt",
        );
    }
    if reason.contains("cooldown has not elapsed") {
        return Error::new(
            "cooldown",
            "shared request cooldown has not elapsed; wait for the recorded cooldown before the next attempt",
        );
    }
    if reason.contains("request interval has not elapsed") {
        return Error::new(
            "request_gap",
            "the minimum request interval has not elapsed; wait for the recorded interval before the next attempt",
        );
    }
    if reason.contains("background polling interval has not elapsed") {
        return Error::new(
            "request_gap",
            "the minimum background polling interval has not elapsed; wait for the recorded interval before the next poll",
        );
    }
    governor_error()
}

pub(crate) fn challenge_header(name: &str, value: &[u8]) -> bool {
    let value = value.trim_ascii();
    if name.eq_ignore_ascii_case("cf-mitigated") {
        value.eq_ignore_ascii_case(b"challenge")
    } else {
        (name.eq_ignore_ascii_case("x-captcha")
            || name.eq_ignore_ascii_case("x-challenge")
            || name
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cf-chl-")))
            && !value.is_empty()
    }
}

/// These fixed-credential readers do not maintain a cookie jar. Refuse any
/// Set-Cookie response without copying its values or guessing cookie names.
/// Issuance alone is not a challenge or an authentication rejection.
pub(crate) fn issues_session_cookie(headers: &reqwest::header::HeaderMap) -> bool {
    headers.contains_key(reqwest::header::SET_COOKIE)
}

/// A redirect hop is never transcript content. Its body is still reviewed in
/// full, but under this much smaller bound, before any follow-up is sent.
const MAX_REDIRECT_BODY: usize = 64 * 1024;

/// Read one complete response body under a fixed bound. An oversized or
/// truncated body is an error, never a partial admission.
fn read_bounded_body(
    raw: &mut reqwest::blocking::Response,
    budget: usize,
) -> Result<Vec<u8>, Error> {
    if raw
        .content_length()
        .is_some_and(|length| length > budget as u64)
    {
        return Err(body_limit());
    }
    let mut body = Vec::new();
    raw.by_ref()
        .take(budget as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| network_error())?;
    if body.len() > budget {
        return Err(body_limit());
    }
    Ok(body)
}

/// The selected lesson identity of a reviewed transcript URL. The caller has
/// already applied `classroom_transcript_url_allowed`, so exactly one `sub_id`
/// pair exists.
fn transcript_sub_id(url: &Url) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == "sub_id")
        .map(|(_, value)| value.into_owned())
}

/// Why a reviewed transcript redirect hop ended the chain. Only real
/// challenge or authentication-refusal facts may carry the challenge
/// outcome; indeterminate facts keep an unknown classification.
enum RedirectIssue {
    AmbiguousLocation,
    Target,
    Challenge,
    AuthRefusal,
    Unreviewable,
    CredentialEcho,
}

/// Cookies issued inside one bounded transcript redirect chain stay in this
/// invocation-only guard. Values are never adopted, stored or retransmitted.
const MAX_ISSUED_COOKIES: usize = 16;
const MAX_ISSUED_COOKIE_BYTES: usize = 8 * 1024;

pub(crate) struct IssuedCookies {
    values: Vec<Zeroizing<String>>,
    declarations: usize,
    bytes: usize,
    complete: bool,
}

impl IssuedCookies {
    pub(crate) fn new() -> Self {
        Self {
            values: Vec::new(),
            declarations: 0,
            bytes: 0,
            complete: true,
        }
    }

    /// Retain both the complete name=value pair and the bare value so an
    /// echo in either spelling is caught. An undecodable or unnameable
    /// declaration marks the set incomplete: the guard then refuses rather
    /// than screening incompletely.
    pub(crate) fn absorb(&mut self, header: Option<&str>) {
        let Some(pair) = header
            .and_then(|header| header.split(';').next())
            .map(str::trim)
        else {
            self.complete = false;
            return;
        };
        let Some((name, untrimmed_value)) = pair.split_once('=') else {
            self.complete = false;
            return;
        };
        let name = name.trim();
        let value = untrimmed_value.trim();
        if !crate::recordings::session::valid_cookie_name(name)
            || !crate::recordings::session::valid_cookie_value(value)
        {
            self.complete = false;
            return;
        }
        let unquoted = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'));
        // A revocation declaration carries no credential to screen.
        if value.is_empty() || unquoted == Some("") {
            return;
        }
        let normalized_pair = (pair.len() != name.len() + 1 + value.len())
            .then(|| format!("{name}={value}"));
        let unquoted_pair = unquoted.map(|value| format!("{name}={value}"));
        let added = pair
            .len()
            .saturating_add(untrimmed_value.len())
            .saturating_add(if untrimmed_value == value {
                0
            } else {
                value.len()
            })
            .saturating_add(normalized_pair.as_ref().map_or(0, String::len))
            .saturating_add(unquoted_pair.as_ref().map_or(0, String::len));
        if self.declarations >= MAX_ISSUED_COOKIES
            || self.bytes.saturating_add(added) > MAX_ISSUED_COOKIE_BYTES
        {
            // Refuse instead of silently dropping a carrier.
            self.complete = false;
            return;
        }
        self.bytes += added;
        self.declarations += 1;
        self.values.push(Zeroizing::new(pair.to_owned()));
        self.values.push(Zeroizing::new(untrimmed_value.to_owned()));
        if untrimmed_value != value {
            self.values.push(Zeroizing::new(value.to_owned()));
        }
        if let Some(pair) = normalized_pair {
            self.values.push(Zeroizing::new(pair));
        }
        if let Some(pair) = unquoted_pair {
            self.values.push(Zeroizing::new(pair));
        }
    }

    /// Once any declaration was lost the guard cannot prove its screen.
    pub(crate) fn overflowed(&self) -> bool {
        !self.complete
    }

    /// Whether candidate bytes carry any retained cookie spelling. The
    /// literal, JSON-escaped, base64 and percent/form views come from
    /// `carries_secret`; a decoded JSON document is searched string by
    /// string so an echo inside a structured body cannot hide.
    pub(crate) fn echoed(&self, candidate: &[u8]) -> bool {
        !self.complete
            || self
                .values
                .iter()
                .any(|value| carries_cookie_value(candidate, value))
            || json_carries_issued_cookie(candidate, &self.values)
    }

    /// Screen the actual structured projection as well as raw bytes. HTML
    /// entity decoding and other parser projections can create a credential
    /// spelling that was not literally present in the source bytes.
    pub(crate) fn echoed_value(&self, candidate: &serde_json::Value) -> bool {
        if !self.complete {
            return true;
        }
        fn text_echoed(guard: &IssuedCookies, text: &str) -> bool {
            if guard
                .values
                .iter()
                .any(|value| carries_cookie_value(text.as_bytes(), value))
            {
                return true;
            }
            if !text.chars().any(char::is_whitespace) {
                return false;
            }
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            guard
                .values
                .iter()
                .any(|value| carries_cookie_value(compact.as_bytes(), value))
        }
        match candidate {
            serde_json::Value::String(text) => text_echoed(self, text),
            serde_json::Value::Number(number) => text_echoed(self, &number.to_string()),
            serde_json::Value::Array(items) => items.iter().any(|item| self.echoed_value(item)),
            serde_json::Value::Object(members) => members.iter().any(|(key, item)| {
                text_echoed(self, key) || self.echoed_value(item)
            }),
            _ => false,
        }
    }
}

/// Both the raw and unquoted spellings of an issued cookie value carry the
/// credential. Neither the value nor a match is ever exposed.
fn carries_cookie_value(bytes: &[u8], value: &str) -> bool {
    let unquoted = value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'));
    let matches = |candidate: &[u8]| {
        carries_secret(candidate, value)
            || unquoted.is_some_and(|value| carries_secret(candidate, value))
    };
    if matches(bytes) {
        return true;
    }
    if !bytes.windows(2).any(|pair| pair == b"\\/") {
        return false;
    }
    // JSON may escape a literal solidus as `\/` even when the surrounding
    // bytes are malformed or have a non-JSON prefix. Review that equivalent
    // spelling without depending on a successful document parse.
    let mut decoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"\\/") {
            decoded.push(b'/');
            index += 2;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    matches(&decoded)
}

struct CookieEchoSeed<'a> {
    values: &'a [Zeroizing<String>],
    echoed: &'a std::cell::Cell<bool>,
}

struct CookieEchoKeySeed<'a> {
    values: &'a [Zeroizing<String>],
    echoed: &'a std::cell::Cell<bool>,
}

struct CookieEchoVisitor<'a> {
    values: &'a [Zeroizing<String>],
    echoed: &'a std::cell::Cell<bool>,
}

impl CookieEchoVisitor<'_> {
    fn check(&self, text: &str) {
        if !self.echoed.get()
            && self
                .values
                .iter()
                .any(|value| carries_cookie_value(text.as_bytes(), value))
        {
            self.echoed.set(true);
        }
    }
}

impl<'de> serde::de::Visitor<'de> for CookieEchoVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<(), E> {
        self.check(value);
        Ok(())
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<(), E> {
        self.check(&value);
        Ok(())
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<S: serde::de::SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        while seq
            .next_element_seed(CookieEchoSeed {
                values: self.values,
                echoed: self.echoed,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while map
            .next_key_seed(CookieEchoKeySeed {
                values: self.values,
                echoed: self.echoed,
            })?
            .is_some()
        {
            map.next_value_seed(CookieEchoSeed {
                values: self.values,
                echoed: self.echoed,
            })?;
        }
        Ok(())
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for CookieEchoSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(CookieEchoVisitor {
            values: self.values,
            echoed: self.echoed,
        })
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for CookieEchoKeySeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_str(CookieEchoVisitor {
            values: self.values,
            echoed: self.echoed,
        })
    }
}

/// Stream every decoded JSON key/value without collapsing duplicate members.
/// If a credential was observed before a later syntax error, the positive
/// finding remains authoritative; no incomplete decoded view is invented.
fn json_carries_issued_cookie(candidate: &[u8], values: &[Zeroizing<String>]) -> bool {
    use serde::de::Deserializer as _;

    if values.is_empty() {
        return false;
    }
    let echoed = std::cell::Cell::new(false);
    let mut deserializer = serde_json::Deserializer::from_slice(candidate);
    let parsed = deserializer.deserialize_any(CookieEchoVisitor {
        values,
        echoed: &echoed,
    });
    let complete = parsed.is_ok() && deserializer.end().is_ok();
    let json_shaped = candidate
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| matches!(byte, b'{' | b'[' | b'"'));
    echoed.into_inner() || (!complete && json_shaped)
}

/// Decode one percent/form view into caller-owned storage without allocating.
/// Credential reviewers keep that storage zeroizing and bounded.
pub(crate) fn percent_decode_into(input: &[u8], plus_as_space: bool, out: &mut Vec<u8>) {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%'
            && index + 2 < input.len()
            && let (Some(high), Some(low)) = (hex(input[index + 1]), hex(input[index + 2]))
        {
            out.push((high << 4) | low);
            index += 3;
            continue;
        }
        out.push(if plus_as_space && input[index] == b'+' {
            b' '
        } else {
            input[index]
        });
        index += 1;
    }
}

/// Compare the reversible forms supported by these readers: literal and
/// JSON-escaped text, standard/URL-safe base64 with or without padding, and
/// form/percent-decoded fields. JSON token decoding stays with each caller.
pub(crate) fn carries_secret(candidate: &[u8], secret: &str) -> bool {
    // None of the supported spellings is shorter than the credential's UTF-8
    // bytes. Reject short field names/values before allocating encodings.
    if secret.is_empty() || candidate.len() < secret.len() {
        return false;
    }
    let escaped = secret
        .bytes()
        .any(|byte| byte < 0x20 || matches!(byte, b'"' | b'\\'))
        .then(|| Zeroizing::new(serde_json::to_string(secret).expect("string serialization")));
    let encoded = Zeroizing::new(STANDARD.encode(secret));
    let url_encoded = encoded
        .bytes()
        .any(|byte| matches!(byte, b'+' | b'/'))
        .then(|| Zeroizing::new(URL_SAFE.encode(secret)));
    let matches = |part: &[u8]| {
        let contains = |text: &str| {
            text.contains(secret)
                || escaped
                    .as_ref()
                    .is_some_and(|value| text.contains(&value[1..value.len() - 1]))
                || text.contains(encoded.trim_end_matches('='))
                || url_encoded
                    .as_ref()
                    .is_some_and(|value| text.contains(value.trim_end_matches('=')))
        };
        // Every needle is valid UTF-8, so a match cannot cross an invalid
        // sequence. Search valid chunks linearly rather than comparing a long
        // needle at every byte of an invalid decoded response.
        let mut remaining = part;
        loop {
            match std::str::from_utf8(remaining) {
                Ok(text) => return contains(text),
                Err(error) => {
                    let valid = error.valid_up_to();
                    let text = std::str::from_utf8(&remaining[..valid])
                        .expect("UTF-8 error identifies a valid prefix");
                    if contains(text) {
                        return true;
                    }
                    let Some(invalid) = error.error_len() else {
                        return false;
                    };
                    remaining = &remaining[valid + invalid..];
                }
            }
        }
    };
    if matches(candidate) {
        return true;
    }
    let has_percent = candidate.contains(&b'%');
    let has_plus = candidate.contains(&b'+');
    if !has_percent && !has_plus {
        return false;
    }
    // A visible string is not necessarily a form field. Decode the entire
    // candidate before splitting on `=` or `&`, retaining both literal-plus
    // and form-plus interpretations. Each view starts from the original bytes.
    let mut decoded = Zeroizing::new(Vec::with_capacity(candidate.len()));
    if has_percent {
        percent_decode_into(candidate, false, &mut decoded);
        if matches(&decoded) {
            return true;
        }
    }
    if has_plus {
        decoded.fill(0);
        decoded.clear();
        percent_decode_into(candidate, true, &mut decoded);
        if matches(&decoded) {
            return true;
        }
    }
    url::form_urlencoded::parse(candidate).any(|(mut key, mut value)| {
        let reflected = matches(key.as_bytes()) || matches(value.as_bytes());
        // Borrowed fields need no copies. Wipe only newly decoded buffers.
        if let std::borrow::Cow::Owned(text) = &mut key {
            zeroize::Zeroize::zeroize(text);
        }
        if let std::borrow::Cow::Owned(text) = &mut value {
            zeroize::Zeroize::zeroize(text);
        }
        reflected
    })
}

/// Check the exact JSON spelling emitted for a scalar without allocating per
/// value. If the bounded buffer is insufficient, refuse rather than expose it.
pub(crate) fn json_scalar_matches(
    value: &serde_json::Value,
    predicate: impl FnOnce(&[u8]) -> bool,
) -> bool {
    if !matches!(
        value,
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null
    ) {
        return true;
    }
    let mut bytes = [0u8; 64];
    let mut output = &mut bytes[..];
    if serde_json::to_writer(&mut output, value).is_err() {
        return true;
    }
    let used = 64 - output.len();
    predicate(&bytes[..used])
}

fn collect_headers(raw: &reqwest::header::HeaderMap) -> Result<BTreeMap<String, String>, Error> {
    let mut headers = BTreeMap::new();
    let mut total = 0;
    for &name in HEADERS {
        for value in raw.get_all(name) {
            let value = value.to_str().map_err(|_| {
                Error::new("invalid_headers", "archive response headers are invalid")
            })?;
            total += name.len() + value.len();
            if total > MAX_HEADERS {
                return Err(Error::new(
                    "invalid_headers",
                    "archive response headers exceed the bound",
                ));
            }
            match headers.entry(name.to_owned()) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(value.to_owned());
                }
                std::collections::btree_map::Entry::Occupied(mut entry) if name == "link" => {
                    entry.get_mut().push_str(", ");
                    entry.get_mut().push_str(value);
                }
                _ => {
                    return Err(Error::new(
                        "invalid_headers",
                        "archive response has ambiguous metadata",
                    ));
                }
            }
        }
    }
    Ok(headers)
}

fn update_validators(entry: &mut Entry, headers: &BTreeMap<String, String>) {
    if let Some(value) = headers.get("etag") {
        entry.etag = Some(value.clone());
    }
    if let Some(value) = headers.get("last-modified") {
        entry.last_modified = Some(value.clone());
    }
}

fn valid_header(value: &str) -> bool {
    value.len() <= MAX_HEADERS && reqwest::header::HeaderValue::from_str(value).is_ok()
}

fn fresh_robots(response: &Response, now: u64) -> bool {
    let checked = response
        .revalidated_at_unix_ms
        .unwrap_or(response.fetched_at_unix_ms);
    now.checked_sub(checked)
        .is_some_and(|age| age < ROBOTS_MAX_AGE_MS)
}

fn unix_ms() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| u64::try_from(value.as_millis()).ok())
        .ok_or_else(|| {
            Error::new(
                "clock_unavailable",
                "cannot read the archive provenance clock",
            )
        })
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn cache_name(url: &Url) -> String {
    format!("{}.json", hash(url.as_str().as_bytes()))
}

/// Only the fixed official directory document has cookie-qualified cache
/// provenance. Robots and every other SourceProfile retain their v1 behavior.
fn organizations_target(client: &ArchiveClient, url: &Url) -> bool {
    client.profile == SourceProfile::Organizations && url.as_str() == ORGANIZATIONS_URL
}

fn admission_cache_name(url: &Url) -> String {
    format!("{}.v2.json", hash(url.as_str().as_bytes()))
}
fn cache_error() -> Error {
    Error::new(
        "cache_unavailable",
        "public source cache cannot be accessed safely",
    )
}
fn corrupt_cache() -> Error {
    Error::new(
        "cache_invalid",
        "public source cache failed integrity validation",
    )
}
fn governor_error() -> Error {
    Error::new(
        "governor_denied",
        "shared request governor cannot authorize or persist this request",
    )
}
fn network_error() -> Error {
    Error::new("network_error", "public source request did not complete")
}
fn body_limit() -> Error {
    Error::new(
        "body_too_large",
        "public source response exceeds the byte bound",
    )
}
fn invalid_url() -> Error {
    Error::new(
        "egress_denied",
        "only approved HTTPS public-source routes are supported",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const TARGET: &str = "https://web.archive.org/web/20240102030405id_/https://www.buaa.edu.cn/";

    #[test]
    fn carried_secrets_cover_every_reversible_encoding() {
        let secret = "abc_123";
        assert!(carries_secret(b"abc_123", secret));
        assert!(carries_secret(br#"{"echo":"abc_123"}"#, secret));
        assert!(carries_secret(
            base64::engine::general_purpose::STANDARD
                .encode(secret)
                .as_bytes(),
            secret
        ));
        assert!(carries_secret(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(secret)
                .as_bytes(),
            secret
        ));
        assert!(carries_secret(b"echo=%61%62%63%5F%31%32%33", secret));
        assert!(carries_secret(b"echo=abc%2B123", "abc+123"));
        assert!(carries_secret(b"echo=a+b", "a b"));
        assert!(carries_secret(
            br#"{"echo":"private\"token"}"#,
            "private\"token"
        ));
        let alphabet_secret = "~~~???x";
        for encoding in [
            STANDARD.encode(alphabet_secret),
            URL_SAFE.encode(alphabet_secret),
        ] {
            assert!(carries_secret(encoding.as_bytes(), alphabet_secret));
            assert!(carries_secret(
                encoding.trim_end_matches('=').as_bytes(),
                alphabet_secret
            ));
        }
        assert!(carries_secret(
            b"echo=%59%57%4A%6A%58%7A%45%79%4D%77%3D%3D",
            secret
        ));
        assert!(!carries_secret(b"an unrelated body", secret));
        assert!(!carries_secret(b"anything", ""));
        assert!(!carries_secret(b"%zz", secret));
        assert!(!carries_secret(b"id", &"x".repeat(4096)));
    }

    #[test]
    fn sse_profile_admits_only_declared_board_and_article_namespaces() {
        for raw in [
            "https://sse.buaa.edu.cn/",
            "https://sse.buaa.edu.cn/robots.txt",
            "https://sse.buaa.edu.cn/xwdt/gsgg/tzgg.htm",
            "https://sse.buaa.edu.cn/xwdt/gsgg/tzgg/2.htm",
            "https://sse.buaa.edu.cn/info/1078/42.htm",
        ] {
            assert!(
                SourceProfile::Sse
                    .validate_url(&Url::parse(raw).unwrap())
                    .is_ok()
            );
        }
        for raw in [
            "http://sse.buaa.edu.cn/",
            "https://sse.buaa.edu.cn/xwdt/gsgg/cgzq.htm",
            "https://sse.buaa.edu.cn/info/1093/42.htm",
            "https://sse.buaa.edu.cn/info/1078/42.htm?query=1",
            "https://foreign.example/info/1078/42.htm",
        ] {
            assert!(
                SourceProfile::Sse
                    .validate_url(&Url::parse(raw).unwrap())
                    .is_err()
            );
        }
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "buaa-archive-net-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn client(&self, mode: CacheMode, server: &Server) -> ArchiveClient {
            ArchiveClient {
                mode,
                profile: SourceProfile::Archive,
                directory: governor::open_directory(&self.0.join("cache"), true, true).unwrap(),
                test_route: Some(server.address),
                test_governor: Some(self.0.join("governor")),
            }
        }

        fn organization_client(&self, mode: CacheMode, server: &Server) -> ArchiveClient {
            ArchiveClient {
                mode,
                profile: SourceProfile::Organizations,
                directory: governor::open_directory(
                    &self.0.join("organizations-cache"),
                    true,
                    true,
                )
                .unwrap(),
                test_route: Some(server.address),
                test_governor: Some(self.0.join("governor")),
            }
        }

        fn spoc_client(&self, mode: CacheMode, server: &Server) -> ArchiveClient {
            let mut client = self.client(mode, server);
            client.profile = SourceProfile::Spoc;
            client
        }

        fn ic_client(&self, mode: CacheMode, server: &Server) -> ArchiveClient {
            let mut client = self.client(mode, server);
            client.profile = SourceProfile::Ic;
            client
        }

        fn classroom_client(
            &self,
            mode: CacheMode,
            server: &Server,
            value: &str,
        ) -> ClassroomClient {
            let mut source = self.client(mode, server);
            source.profile = SourceProfile::Classroom;
            let _base =
                governor::open_directory(&self.0.join("classroom-cache"), true, true).unwrap();
            source.directory = governor::open_directory(
                &self.0.join("classroom-cache").join(hash(value.as_bytes())),
                true,
                true,
            )
            .unwrap();
            let mut cookie = reqwest::header::HeaderValue::from_str(value).unwrap();
            cookie.set_sensitive(true);
            ClassroomClient {
                source,
                cookie: RequestCookie {
                    header: cookie,
                    expires: None,
                },
            }
        }

        fn governor(&self) -> Governor {
            Governor::isolated_for_test(&self.0.join("governor")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Server {
        address: std::net::SocketAddr,
        requests: mpsc::Receiver<(Instant, String)>,
        request_count: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl Server {
        fn new(mut handler: impl FnMut(&mut TcpStream, &str) + Send + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let (server_requests, requests) = mpsc::channel();
            let request_count = Arc::new(AtomicUsize::new(0));
            let server_stop = Arc::clone(&stop);
            let server_count = Arc::clone(&request_count);
            let worker = thread::spawn(move || {
                Self::serve(
                    listener,
                    server_stop,
                    server_requests,
                    server_count,
                    &mut handler,
                );
            });
            Self {
                address,
                requests,
                request_count,
                stop,
                worker: Some(worker),
            }
        }

        fn serve(
            listener: TcpListener,
            stop: Arc<AtomicBool>,
            requests: mpsc::Sender<(Instant, String)>,
            count: Arc<AtomicUsize>,
            handler: &mut dyn FnMut(&mut TcpStream, &str),
        ) {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        socket
                            .set_write_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut bytes = Vec::new();
                        let mut byte = [0];
                        while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 32 * 1024 {
                            match socket.read(&mut byte) {
                                Ok(1) => bytes.push(byte[0]),
                                _ => break,
                            }
                        }
                        let request = String::from_utf8(bytes).unwrap();
                        requests.send((Instant::now(), request.clone())).unwrap();
                        count.fetch_add(1, Ordering::SeqCst);
                        handler(&mut socket, &request);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("loopback listener failed: {error}"),
                }
            }
        }

        fn count(&self) -> usize {
            self.request_count.load(Ordering::SeqCst)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }

    fn reply(socket: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
            body.len()
        );
        let _ = socket.write_all(head.as_bytes());
        let _ = socket.write_all(body);
    }

    fn seed(client: &ArchiveClient, url: &str, body: &[u8], immutable: bool) {
        client
            .save(&Entry {
                admission: if organizations_target(client, &Url::parse(url).unwrap()) {
                    CookieAdmission::CookieFree
                } else {
                    CookieAdmission::Unknown
                },
                response: Response {
                    url: url.to_owned(),
                    status: 200,
                    headers: BTreeMap::new(),
                    body: body.to_vec(),
                    sha256: hash(body),
                    fetched_at_unix_ms: unix_ms().unwrap(),
                    cache_status: CacheStatus::Miss,
                    revalidated_at_unix_ms: None,
                    revalidation_status: None,
                },
                immutable,
                etag: None,
                last_modified: None,
            })
            .unwrap();
    }

    fn seed_robots(client: &ArchiveClient) {
        seed(client, ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
    }

    fn seed_college_html(client: &ArchiveClient, url: &str, body: &[u8]) {
        seed(client, url, body, false);
        let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
        entry
            .response
            .headers
            .insert("content-type".into(), "text/html; charset=utf-8".into());
        client.save(&entry).unwrap();
    }

    const SCE_XYXW_ROOT: &str = "<div class='news-box'><a href='xwzx/xyxw.htm'>学院新闻</a></div>";
    const SCE_XYXW_BOARD: &str = "<head><title>学院新闻-化学学院</title></head><div class='fy-list'><ul><li><span>2000-02-29</span><a href='../info/1013/42.htm'>Distinct listing teaser</a></li></ul></div>";
    const SCE_XYXW_PDF_PATH: &str = "/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf";
    const SCE_XYXW_ARTICLE: &str = "<div class='c-content'><h1 class='c-title'>Own complete original</h1><div class='other-s'>发布日期：2000-02-29</div><div class='nr-info'><div id='vsb_content'><div class='v_news_content'><p>Whole source paragraph.</p><script>showVsbpdfIframe(\"/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf\",\"100%\");</script></div></div></div></div>";
    const SCE_ORIGINAL: &[u8] = b"%PDF-1.7\nSynthetic retained document.\n%%EOF\n";

    fn seed_sce_pdf_sources(client: &ArchiveClient) {
        seed(client, SCE_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
        seed_college_html(client, SCE_ROOT_URL, SCE_XYXW_ROOT.as_bytes());
        seed_college_html(client, SCE_NOTICES_URL, SCE_XYXW_BOARD.as_bytes());
        seed_college_html(
            client,
            "https://sce.buaa.edu.cn/info/1013/42.htm",
            SCE_XYXW_ARTICLE.as_bytes(),
        );
    }

    #[test]
    fn cms_pdf_refresh_rejects_wrong_mime_without_revalidating_identical_original_bytes() {
        for (profile, robots, target_url) in [
            (
                SourceProfile::Scse,
                SCSE_ROBOTS_URL,
                "https://scse.buaa.edu.cn/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf",
            ),
            (
                SourceProfile::Sce,
                SCE_ROBOTS_URL,
                "https://sce.buaa.edu.cn/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf",
            ),
        ] {
            let fixture = Fixture::new();
            let mut refresh_number = 0;
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /__local/C/C7/70/"));
                refresh_number += 1;
                let headers = if refresh_number == 1 {
                    "Content-Type: text/html\r\n"
                } else {
                    "Content-Type: application/pdf\r\n"
                };
                reply(socket, 200, headers, SCE_ORIGINAL);
            });
            let mut client = fixture.client(CacheMode::Offline, &server);
            client.profile = profile;
            seed(&client, robots, b"User-agent: *\nAllow: /\n", false);
            seed(&client, target_url, SCE_ORIGINAL, true);
            let target = Url::parse(target_url).unwrap();
            let mut original = client.load(&target).unwrap().unwrap();
            original
                .response
                .headers
                .insert("content-type".into(), "application/pdf".into());
            client.save(&original).unwrap();
            let observe = |response: &Response| {
                crate::announcements::viewer::validate_document_mime(
                    response.headers.get("content-type").map(String::as_str),
                )?;
                Ok((
                    response.body.clone(),
                    response.headers.clone(),
                    response.fetched_at_unix_ms,
                    response.revalidated_at_unix_ms,
                    response.revalidation_status,
                ))
            };
            let before = client.get(&target, true, observe).unwrap();
            let client = client.with_cache_mode(CacheMode::Revalidate);
            assert_eq!(
                client.get(&target, true, observe).unwrap_err().code,
                "unavailable"
            );
            let client = client.with_cache_mode(CacheMode::Offline);
            let after = client.get(&target, true, observe).unwrap();
            assert_eq!(after, before);
            let revalidated = client
                .with_cache_mode(CacheMode::Revalidate)
                .get(&target, true, observe)
                .unwrap();
            assert_eq!(revalidated.0, before.0);
            assert_eq!(revalidated.1, before.1);
            assert_eq!(revalidated.2, before.2);
            assert!(revalidated.3.is_some());
            assert_eq!(revalidated.4, Some(200));
            assert_eq!(server.count(), 2);
        }
    }

    #[test]
    fn chemistry_probe_does_not_admit_computer_science_sources() {
        const BODY: &[u8] = b"<html><title>Synthetic chemistry root</title></html>";
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET / HTTP/1.1"));
            let headers = request.to_ascii_lowercase();
            assert!(!headers.contains("cookie:") && !headers.contains("authorization:"));
            reply(socket, 200, "Content-Type: text/html\r\n", BODY);
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Sce;
        for raw in [
            "https://scse.buaa.edu.cn/",
            "https://sce.buaa.edu.cn/xwgg/gggs.htm",
        ] {
            assert_eq!(
                client
                    .snapshot(&Url::parse(raw).unwrap(), false)
                    .unwrap_err()
                    .code,
                "egress_denied"
            );
        }
        assert_eq!(server.count(), 0);
        seed(&client, SCE_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
        let original = client
            .snapshot(&Url::parse(SCE_ROOT_URL).unwrap(), false)
            .unwrap();
        assert_eq!(original.body, BODY);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn sce_pdf_paths_join_reviewed_namespace_without_widening_html_scope() {
        assert!(sce_path_allowed(SCE_XYXW_PDF_PATH));
        for path in [
            "/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.jpg",
            "/__local/C/C7/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf",
            "/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf",
            "/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB.pdf",
        ] {
            assert!(!sce_path_allowed(path), "unreviewed path {path}");
        }
        for path in [
            "/",
            "/robots.txt",
            "/xwzx/xyxw.htm",
            "/xwzx/xyxw/30.htm",
            "/info/1013/42.htm",
        ] {
            assert!(sce_path_allowed(path), "reviewed path {path}");
        }
        for path in [
            "/info/1032/42.htm",
            "/bksjy/jxgg.htm",
            "/xwzx/xyxw/x.htm",
            "/info/1013/12345678901.htm",
        ] {
            assert!(!sce_path_allowed(path), "retired or invalid path {path}");
        }
    }

    #[test]
    fn sce_document_requires_retained_membership_and_refreshes_only_the_original() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /__local/C/C7/70/"));
            let headers = request.to_ascii_lowercase();
            assert!(!headers.contains("cookie:") && !headers.contains("authorization:"));
            reply(
                socket,
                200,
                "Content-Type: application/pdf\r\n",
                SCE_ORIGINAL,
            );
        });
        let mut client = fixture.client(CacheMode::Revalidate, &server);
        client.profile = SourceProfile::Sce;
        seed_sce_pdf_sources(&client);
        let missing = Url::parse("https://sce.buaa.edu.cn/info/1013/43.htm").unwrap();
        assert_eq!(
            crate::announcements::sce::document_with_client(
                client,
                CacheMode::Revalidate,
                &missing,
                1,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Sce;
        let article = Url::parse("https://sce.buaa.edu.cn/info/1013/42.htm").unwrap();
        let result = crate::announcements::sce::document_with_client(
            client,
            CacheMode::Revalidate,
            &article,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(result["type"], "announcement_document");
        assert_eq!(result["result"], "source_document_bytes");
        assert_eq!(
            result["document"]["byte_length"],
            serde_json::json!(SCE_ORIGINAL.len())
        );
        assert_eq!(result["document"]["sha256"], hash(SCE_ORIGINAL));
        let exported = STANDARD
            .decode(result["document"]["content_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(exported, SCE_ORIGINAL);
        assert_eq!(
            result["retrieval"]["source_url"],
            format!("https://sce.buaa.edu.cn{SCE_XYXW_PDF_PATH}")
        );
        assert_eq!(
            result["source_article"]["response_body_sha256"],
            hash(SCE_XYXW_ARTICLE.as_bytes())
        );
        assert_eq!(
            result["source_listing"]["response_body_sha256"],
            hash(SCE_XYXW_BOARD.as_bytes())
        );
        assert_eq!(
            result["directory_attribution"]["root_retrieval"]["response_body_sha256"],
            hash(SCE_XYXW_ROOT.as_bytes())
        );
        assert_eq!(result["retrieval"]["cache_status"], "miss");
        assert_eq!(result["source_listing"]["cache_status"], "hit");
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Sce;
        let cached = crate::announcements::sce::document_with_client(
            client,
            CacheMode::Offline,
            &article,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(cached["retrieval"]["cache_status"], "hit");
        assert_eq!(cached["document"], result["document"]);
        assert_eq!(cached["source_article"], result["source_article"]);
        assert_eq!(cached["source_listing"], result["source_listing"]);
        assert_eq!(
            cached["directory_attribution"],
            result["directory_attribution"]
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Sce;
        let revalidated = crate::announcements::sce::document_with_client(
            client,
            CacheMode::Revalidate,
            &article,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(revalidated["retrieval"]["cache_status"], "revalidated");
        assert_eq!(revalidated["document"], result["document"]);
        assert_eq!(revalidated["source_article"], result["source_article"]);
        assert_eq!(revalidated["source_listing"], result["source_listing"]);
        assert_eq!(
            revalidated["directory_attribution"],
            result["directory_attribution"]
        );
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn sce_document_refuses_unbound_or_unsafe_source_snapshots_before_document_transport() {
        for (url, body, expected) in [
            (
                SCE_ROOT_URL,
                "<title>No reviewed board</title>".to_owned(),
                "unsupported",
            ),
            (
                SCE_ROOT_URL,
                "<template><a href='xwzx/xyxw.htm'>学院新闻</a></template>".to_owned(),
                "unsupported",
            ),
            (
                SCE_ROOT_URL,
                format!("{SCE_XYXW_ROOT}<input type='password'>"),
                "unavailable",
            ),
            (
                SCE_NOTICES_URL,
                SCE_XYXW_BOARD.replace("1013/42", "1013/43"),
                "unsupported",
            ),
            (
                SCE_NOTICES_URL,
                format!("{SCE_XYXW_BOARD}<input name='csrf_token' value='synthetic'>"),
                "unavailable",
            ),
            (
                "https://sce.buaa.edu.cn/info/1013/42.htm",
                SCE_XYXW_ARTICLE.replace("showVsbpdfIframe(", "unreviewedViewer("),
                "unsupported",
            ),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(|_, _| panic!("unbound document must not reach transport"));
            let mut client = fixture.client(CacheMode::Revalidate, &server);
            client.profile = SourceProfile::Sce;
            seed_sce_pdf_sources(&client);
            seed_college_html(&client, url, body.as_bytes());
            let article = Url::parse("https://sce.buaa.edu.cn/info/1013/42.htm").unwrap();
            assert_eq!(
                crate::announcements::sce::document_with_client(
                    client,
                    CacheMode::Revalidate,
                    &article,
                    1,
                    serde_json::json!({}),
                )
                .unwrap_err()
                .code,
                expected,
                "refused source {url}"
            );
            assert_eq!(server.count(), 0);
        }
    }

    #[test]
    fn sce_document_later_page_requires_a_retained_advertised_destination() {
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("all selected sources are retained"));
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Sce;
        seed_sce_pdf_sources(&client);
        let latest = format!("{SCE_XYXW_BOARD}<a href='xyxw/30.htm'>2</a>");
        seed_college_html(&client, SCE_NOTICES_URL, latest.as_bytes());
        let selected = "https://sce.buaa.edu.cn/xwzx/xyxw/30.htm";
        let page_two_board = SCE_XYXW_BOARD.replace("../info/", "../../info/");
        seed_college_html(&client, selected, page_two_board.as_bytes());
        let pdf = format!("https://sce.buaa.edu.cn{SCE_XYXW_PDF_PATH}");
        seed(&client, &pdf, SCE_ORIGINAL, true);
        let article = Url::parse("https://sce.buaa.edu.cn/info/1013/42.htm").unwrap();
        let result = crate::announcements::sce::document_with_client(
            client,
            CacheMode::Offline,
            &article,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(result["source_listing"]["source_url"], selected);
        let mut client = fixture.client(CacheMode::Revalidate, &server);
        client.profile = SourceProfile::Sce;
        assert_eq!(
            crate::announcements::sce::document_with_client(
                client,
                CacheMode::Revalidate,
                &article,
                3,
                serde_json::json!({}),
            )
            .unwrap_err()
            .code,
            "unavailable"
        );
        assert_eq!(server.count(), 0);
    }

    #[test]
    fn sce_document_article_admission_keeps_safe_layout_failures_not_unsafe_bodies() {
        for (content_type, body, retained) in [
            (
                "text/html",
                "<title>Changed article layout</title>".to_owned(),
                true,
            ),
            ("text/plain", SCE_XYXW_ARTICLE.to_owned(), false),
            (
                "text/html",
                format!("<base href='https://foreign.example/'>{SCE_XYXW_ARTICLE}"),
                false,
            ),
            (
                "text/html",
                format!("{SCE_XYXW_ARTICLE}<input type='password'>"),
                false,
            ),
        ] {
            let fixture = Fixture::new();
            let original: Arc<[u8]> = Arc::from(body.as_bytes());
            let served = Arc::clone(&original);
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /info/1013/42.htm HTTP/1.1"));
                reply(
                    socket,
                    200,
                    &format!("Content-Type: {content_type}\r\n"),
                    &served,
                );
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            client.profile = SourceProfile::Sce;
            seed(&client, SCE_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
            seed_college_html(&client, SCE_ROOT_URL, SCE_XYXW_ROOT.as_bytes());
            seed_college_html(&client, SCE_NOTICES_URL, SCE_XYXW_BOARD.as_bytes());
            let article = Url::parse("https://sce.buaa.edu.cn/info/1013/42.htm").unwrap();
            assert_eq!(
                crate::announcements::sce::document_with_client(
                    client,
                    CacheMode::PreferCache,
                    &article,
                    1,
                    serde_json::json!({}),
                )
                .unwrap_err()
                .code,
                "unavailable"
            );
            let mut cached = fixture.client(CacheMode::Offline, &server);
            cached.profile = SourceProfile::Sce;
            if retained {
                let source = cached.snapshot(&article, false).unwrap();
                assert_eq!(source.body.as_slice(), original.as_ref());
                assert_eq!(source.sha256, hash(&original));
            } else {
                assert!(cached.load(&article).unwrap().is_none());
            }
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn review_regression_math_discovery_retains_only_safe_source_bytes() {
        for unsafe_body in [false, true] {
            let body: &[u8] = if unsafe_body {
                br#"<form><input type="password"><input name="csrf_token" value="synthetic"></form>"#
            } else {
                b"<p>Public listing layout changed.</p>"
            };
            let fixture = Fixture::new();
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /index/xygg.htm "));
                reply(socket, 200, "Content-Type: text/html\r\n", body);
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            client.profile = SourceProfile::Math;
            seed(
                &client,
                MATH_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            seed_college_html(
                &client,
                MATH_ROOT_URL,
                "<a href=\"/index/xygg.htm\">学院公告</a>".as_bytes(),
            );
            let target = Url::parse("https://math.buaa.edu.cn/info/1294/42.htm").unwrap();
            crate::announcements::math::article_with_client(
                client,
                CacheMode::PreferCache,
                &target,
                serde_json::json!({}),
            )
            .unwrap_err();
            let mut offline = fixture.client(CacheMode::Offline, &server);
            offline.profile = SourceProfile::Math;
            let source = Url::parse(MATH_NOTICES_URL).unwrap();
            if unsafe_body {
                assert!(
                    offline.load(&source).unwrap().is_none(),
                    "authentication form entered the public cache"
                );
                assert_eq!(
                    offline.snapshot(&source, false).unwrap_err().code,
                    "offline_miss"
                );
            } else {
                let cached = offline.snapshot(&source, false).unwrap();
                assert_eq!(cached.body, body);
                assert_eq!(cached.sha256, hash(body));
                assert_eq!(cached.cache_status, CacheStatus::Hit);
                assert_eq!(
                    crate::announcements::math::article_with_client(
                        offline,
                        CacheMode::Offline,
                        &target,
                        serde_json::json!({}),
                    )
                    .unwrap_err()
                    .code,
                    "unavailable"
                );
            }
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn review_regression_unsafe_successful_listing_is_refused_before_cache_save() {
        for declares_target in [false, true] {
            let row = if declares_target {
                r#"<li><a href="/info/1053/42.htm">Selected notice</a><span>2026-10-21</span></li>"#
            } else {
                r#"<li><a href="/info/1053/41.htm">Other notice</a><span>2026-10-21</span></li>"#
            };
            let body = format!(
                r#"<title>Fixture</title><form><input type="password" name="password"><input type="hidden" name="csrf_token" value="synthetic"></form><div class="nymain"><div class="ny-right"><div class="text-list"><ul>{row}</ul></div></div></div>"#
            );
            let fixture = Fixture::new();
            let server_body = body.clone().into_bytes();
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /tzgg.htm "));
                reply(socket, 200, "Content-Type: text/html\r\n", &server_body);
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            client.profile = SourceProfile::Yqgdxy;
            seed(
                &client,
                YQGDXY_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            seed_college_html(
                &client,
                YQGDXY_ROOT_URL,
                "<a href=\"tzgg.htm\">通知公告</a>".as_bytes(),
            );
            let target = Url::parse("https://yqgdxy.buaa.edu.cn/info/1053/42.htm").unwrap();
            let error = crate::announcements::yqgdxy::article_with_client(
                client,
                CacheMode::PreferCache,
                &target,
                1,
                serde_json::json!({}),
            )
            .unwrap_err();
            assert_eq!(error.code, "unavailable");

            let mut offline = fixture.client(CacheMode::Offline, &server);
            offline.profile = SourceProfile::Yqgdxy;
            let source = Url::parse(YQGDXY_NOTICES_URL).unwrap();
            assert!(offline.load(&source).unwrap().is_none());
            assert_eq!(
                offline.snapshot(&source, false).unwrap_err().code,
                "offline_miss"
            );
            assert_eq!(server.count(), 1);
        }
    }

    fn assert_missing_ordinal_retains_admitted_source(
        profile: SourceProfile,
        root: &str,
        board: &str,
        target: &str,
    ) {
        const BODY: &[u8] = b"<p>Public board without the requested page ordinal.</p>";
        let fixture = Fixture::new();
        let expected_path = Url::parse(board).unwrap().path().to_owned();
        let server = Server::new(move |socket, request| {
            assert!(request.starts_with(&format!("GET {expected_path} ")));
            reply(socket, 200, "Content-Type: text/html\r\n", BODY);
        });
        let client_for = |mode| {
            let mut client = fixture.client(mode, &server);
            client.profile = profile;
            client
        };
        let client = client_for(CacheMode::PreferCache);
        seed(
            &client,
            profile.robots_url(),
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed_college_html(
            &client,
            root,
            format!("<a href=\"{board}\">Source notice board</a>").as_bytes(),
        );
        let target = Url::parse(target).unwrap();
        let consume = |client, mode| match profile {
            SourceProfile::Yqgdxy => crate::announcements::yqgdxy::article_with_client(
                client,
                mode,
                &target,
                2,
                serde_json::json!({}),
            ),
            SourceProfile::Ase => crate::announcements::ase::article_with_client(
                client,
                mode,
                &target,
                2,
                serde_json::json!({}),
            ),
            SourceProfile::Wrj => crate::announcements::wrj::article_with_client(
                client,
                mode,
                &target,
                2,
                serde_json::json!({}),
            ),
            SourceProfile::Sse => crate::announcements::sse::article_with_client(
                client,
                mode,
                &target,
                2,
                serde_json::json!({}),
            ),
            _ => unreachable!(),
        };
        let error = consume(client, CacheMode::PreferCache).unwrap_err();
        let offline = client_for(CacheMode::Offline);
        let cached = offline
            .snapshot(&Url::parse(board).unwrap(), false)
            .unwrap();
        assert_eq!(cached.body, BODY);
        assert_eq!(cached.sha256, hash(BODY));
        assert_eq!(cached.cache_status, CacheStatus::Hit);
        assert_eq!(
            consume(offline, CacheMode::Offline).unwrap_err().code,
            error.code
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn review_regression_yqgdxy_missing_ordinal_retains_source() {
        assert_missing_ordinal_retains_admitted_source(
            SourceProfile::Yqgdxy,
            YQGDXY_ROOT_URL,
            YQGDXY_NOTICES_URL,
            "https://yqgdxy.buaa.edu.cn/info/1053/42.htm",
        );
    }

    #[test]
    fn review_regression_ase_missing_ordinal_retains_source() {
        assert_missing_ordinal_retains_admitted_source(
            SourceProfile::Ase,
            ASE_ROOT_URL,
            ASE_NOTICES_URL,
            "https://ase.buaa.edu.cn/info/1052/42.htm",
        );
    }

    #[test]
    fn review_regression_wrj_missing_ordinal_retains_source() {
        assert_missing_ordinal_retains_admitted_source(
            SourceProfile::Wrj,
            WRJ_ROOT_URL,
            WRJ_NOTICES_URL,
            "https://wrj.buaa.edu.cn/info/1008/42.htm",
        );
    }

    #[test]
    fn review_regression_sse_missing_ordinal_retains_source() {
        assert_missing_ordinal_retains_admitted_source(
            SourceProfile::Sse,
            SSE_ROOT_URL,
            SSE_NOTICES_URL,
            "https://sse.buaa.edu.cn/info/1078/42.htm",
        );
    }

    #[test]
    fn review_regression_yqgdxy_article_drift_returns_and_retains_original() {
        const BODY: &[u8] =
            b"<p>Original article layout changed without authentication signals.</p>";
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1053/42.htm "));
            reply(
                socket,
                200,
                "Content-Type: text/html; charset=utf-8\r\n",
                BODY,
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Yqgdxy;
        seed(
            &client,
            YQGDXY_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed_college_html(
            &client,
            YQGDXY_ROOT_URL,
            "<a href=\"tzgg.htm\">通知公告</a>".as_bytes(),
        );
        seed_college_html(&client, YQGDXY_NOTICES_URL, br#"<title>Fixture</title><div class="nymain"><div class="ny-right"><div class="text-list"><ul><li><a href="/info/1053/42.htm">Fixture article</a><span>2026-10-21</span></li></ul></div></div></div>"#);
        let target = Url::parse("https://yqgdxy.buaa.edu.cn/info/1053/42.htm").unwrap();
        let output = crate::announcements::yqgdxy::article_with_client(
            client,
            CacheMode::PreferCache,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["result"], "fallback");
        assert_eq!(output["raw_html"], STANDARD.encode(BODY));
        assert_eq!(output["raw_html_sha256"], hash(BODY));
        assert_eq!(output["body_byte_length"], BODY.len());
        let mut offline = fixture.client(CacheMode::Offline, &server);
        offline.profile = SourceProfile::Yqgdxy;
        let retained = offline.snapshot(&target, false).unwrap();
        assert_eq!(retained.body, BODY);
        assert_eq!(retained.sha256, hash(BODY));
        let mut cached = crate::announcements::yqgdxy::article_with_client(
            offline,
            CacheMode::Offline,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        let mut expected = output;
        cached["retrieval"]["cache_status"] = serde_json::json!("hit");
        expected["retrieval"]["cache_status"] = serde_json::json!("hit");
        assert_eq!(cached, expected);
        assert_eq!(server.count(), 1);
    }

    const CLASSROOM_TEST_URL: &str = "https://classroom.msa.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42";
    const CLASSROOM_TEST_BODY: &[u8] = br#"{"code":0,"msg":"","total":1,"list":[{"sub_id":"42","resource_guid":"","all_content":[{"BeginSec":0,"EndSec":3,"Text":"First <not markup>","TransText":""},{"BeginSec":2,"EndSec":4,"Text":"Second","TransText":"translated"}],"trans_content":"not a timing source"}]}"#;

    fn classroom_track(response: &Response) -> Result<Result<serde_json::Value, Error>, Error> {
        crate::recordings::subtitles::process_http(response, "42", "")
    }

    #[test]
    fn classroom_ppt_route_requires_the_lesson_and_bounded_page_on_the_classroom_origin() {
        let base = format!("{CLASSROOM_ORIGIN}{CLASSROOM_PPT_PATH}");
        let query = "course_id=7&sub_id=42&resource_guid=abc123&page=1&per_page=100";
        let valid = Url::parse(&format!("{base}?{query}")).unwrap();
        assert!(classroom_source_url_allowed(&valid));
        assert!(SourceProfile::Classroom.validate_url(&valid).is_ok());
        assert!(!classroom_transcript_url_allowed(&valid));
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("invalid PPT route reached the network"));
        let client = fixture.classroom_client(CacheMode::PreferCache, &server, "session=synthetic");
        for invalid in [
            valid.as_str().replace("classroom.msa", "resource.msa"),
            valid.as_str().replace("https://", "http://"),
            format!("{valid}#fragment"),
            format!("{valid}&page=2"),
            format!("{valid}&token=extra"),
            format!("{valid}&"),
            valid.as_str().replace("course_id=7&", ""),
            valid.as_str().replace("sub_id=42", "sub_id=-1"),
            valid.as_str().replace("abc123", "a%2Fb"),
            valid.as_str().replace("page=1&", "page=0&"),
            valid.as_str().replace("per_page=100", "per_page=513"),
        ] {
            let target = Url::parse(&invalid).unwrap();
            assert!(client.get_source(&target, |_| Ok(())).is_err());
        }
        assert_eq!(server.count(), 0);
    }

    #[test]
    fn classroom_source_routes_reject_query_and_origin_retargeting_before_requests() {
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("invalid source route reached network"));
        let client = fixture.classroom_client(CacheMode::PreferCache, &server, "session=synthetic");
        for target in [
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=42&sub_id=43",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=42&course_id=7",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/portal-home-setting/get-sub-info?sub_id=42&course_id=7&tenant_code=22",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/portal-home-setting/get-sub-info?sub_id=42&tenant_code=21",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=18446744073709551616",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=0",
            "https://classroom.msa.buaa.edu.cn/robots.txt",
            "https://example.invalid/courseapi/v3/multi-search/get-sub-detail?sub_id=42",
        ] {
            let url = Url::parse(target).unwrap();
            assert!(client.get_source(&url, |_| Ok(())).is_err(), "{target}");
        }
        assert_eq!(server.count(), 0);
    }

    #[test]
    fn stored_cookie_expiring_during_governor_wait_never_reaches_transport() {
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("expired stored credential reached the network"));
        let mut client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=expiring");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let governor = fixture.governor();
        acquire(&governor)
            .unwrap()
            .finish(Outcome::Success)
            .unwrap();
        // The credential must expire during the governor wait, so its lifetime
        // is half the configured request gap rather than a fixed second.
        let half_gap = Duration::from_millis(crate::governor::MIN_INTERVAL_MS / 2);
        client.cookie.expires = Some(SystemTime::now() + half_gap);
        let started = Instant::now();
        let error = client
            .get(&Url::parse(CLASSROOM_TEST_URL).unwrap(), classroom_track)
            .unwrap_err();
        assert_eq!(error.code, "unavailable");
        assert!(started.elapsed() >= half_gap);
        assert_eq!(server.count(), 0);
        let status = governor.status().unwrap();
        assert!(!status.safety_latched);
        assert!(!status.authentication_armed);
        assert_eq!(status.consecutive_network_failures, 0);
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.0.join("governor/state.json")).unwrap())
                .unwrap();
        assert!(state["pending"].is_null());
    }

    #[test]
    fn classroom_source_application_rejection_latches_before_cache_persistence() {
        const REJECTED: &[u8] = br#"{"code":1,"data":null}"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(
                request.starts_with("GET /courseapi/v3/multi-search/get-sub-detail?sub_id=42 ")
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("cookie: session=synthetic")
            );
            reply(
                socket,
                200,
                "Content-Type: text/html; charset=UTF-8\r\n",
                REJECTED,
            );
        });
        let client = fixture.classroom_client(CacheMode::PreferCache, &server, "session=synthetic");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=42",
        )
        .unwrap();
        let error = client
            .get_source(&url, |response| {
                crate::recordings::subtitles::validate_http_application(&response.body)
            })
            .unwrap_err();
        assert_eq!(error.code, "auth_latched");
        assert!(!fixture.governor().status().unwrap().safety_latched);
        assert!(client.source.load(&url).unwrap().is_none());
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn classroom_fresh_unreviewed_mime_cannot_hide_behind_equal_cached_bytes() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: application/pdf\r\n",
                CLASSROOM_TEST_BODY,
            );
        });
        let client =
            fixture.classroom_client(CacheMode::Revalidate, &server, "session=mime-boundary");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed(
            &client.source,
            CLASSROOM_TEST_URL,
            CLASSROOM_TEST_BODY,
            true,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let mut original = client.source.load(&url).unwrap().unwrap();
        original
            .response
            .headers
            .insert("content-type".into(), "application/json".into());
        client.source.save(&original).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "auth_latched"
        );
        let after = client.source.load(&url).unwrap().unwrap().response;
        assert_eq!(after.body, original.response.body);
        assert_eq!(after.headers, original.response.headers);
        assert_eq!(
            after.revalidated_at_unix_ms,
            original.response.revalidated_at_unix_ms
        );
        assert!(!fixture.governor().status().unwrap().safety_latched);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn classroom_missing_track_layout_is_retained_for_cache_only_correction() {
        const ADMITTED_LAYOUT_DRIFT: &[u8] = br#"{"code":0,"msg":"ok"}"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ADMITTED_LAYOUT_DRIFT,
            );
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=layout-boundary");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap().unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(
            client.source.load(&url).unwrap().unwrap().response.body,
            ADMITTED_LAYOUT_DRIFT
        );
        assert!(!fixture.governor().status().unwrap().safety_latched);
        assert_eq!(
            client.get(&url, classroom_track).unwrap().unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn classroom_session_input_is_cookie_pairs_not_password_or_header_injection() {
        for valid in [
            "session=opaque-value",
            "session=a==; other=",
            "same=a; same=b",
            "session=\"quoted-value\"",
        ] {
            assert!(valid_session_cookie(valid));
        }
        for invalid in [
            "",
            "not-a-cookie",
            "=value",
            "a=b; broken",
            "a=b\r\nAuthorization: leaked",
            "a=b\\c",
            "a=b,c",
            "a=\"unclosed",
            "a=non ascii 字",
        ] {
            assert!(!valid_session_cookie(invalid));
        }
    }

    #[test]
    fn classroom_cookie_is_target_only_and_cached_bodies_are_session_scoped() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            if request.starts_with("GET /robots.txt ") {
                assert!(!request.to_ascii_lowercase().contains("cookie:"));
                reply(socket, 404, "", b"no robots");
            } else {
                assert!(request.starts_with(
                    "GET /courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42 "
                ));
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("cookie: session=synthetic-secret")
                );
                reply(
                    socket,
                    200,
                    "Content-Type: application/json; charset=utf-8\r\n",
                    CLASSROOM_TEST_BODY,
                );
            }
        });
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=synthetic-secret");
        let first = client.get(&url, classroom_track).unwrap().unwrap();
        assert_eq!(
            first["segments"],
            serde_json::json!([
                {"source_order":1,"start_ms":0,"end_ms":3000,"text":"First <not markup>","translation":""},
                {"source_order":2,"start_ms":2000,"end_ms":4000,"text":"Second","translation":"translated"},
            ])
        );
        assert_eq!(first["original"]["sha256"], hash(CLASSROOM_TEST_BODY));
        assert_eq!(first["original"]["hash_scope"], "entire_http_response_body");
        assert_eq!(
            first["provenance"]["resource_guid_status"],
            "absent_in_native_track"
        );
        let (robots_at, _) = server.requests.recv().unwrap();
        let (target_at, _) = server.requests.recv().unwrap();
        assert!(
            target_at.duration_since(robots_at)
                >= Duration::from_millis(crate::governor::MIN_INTERVAL_MS)
        );
        let before = fs::read(fixture.0.join("governor/state.json")).unwrap();
        let cached = client.get(&url, classroom_track).unwrap().unwrap();
        assert_eq!(cached["segments"], first["segments"]);
        assert_eq!(cached["original"], first["original"]);
        assert_eq!(cached["network_access"], false);
        assert_eq!(cached["source_objects_fetched"], false);
        assert_eq!(
            client.source.get(&url, true, |_| Ok(())).unwrap_err().code,
            "permission"
        );
        let other =
            fixture.classroom_client(CacheMode::Offline, &server, "session=another-account");
        assert_eq!(
            other.get(&url, classroom_track).unwrap_err().code,
            "offline_miss"
        );
        for rejected in [
            "https://spoc.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&format=json&sub_id=42",
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42&extra=1",
            CLASSROOM_ROBOTS_URL,
        ] {
            assert!(
                client
                    .get(&Url::parse(rejected).unwrap(), classroom_track)
                    .is_err()
            );
        }
        assert_eq!(server.count(), 2);
        assert_eq!(
            before,
            fs::read(fixture.0.join("governor/state.json")).unwrap()
        );
        for file in fs::read_dir(
            fixture
                .0
                .join("classroom-cache")
                .join(hash(b"session=synthetic-secret")),
        )
        .unwrap()
        {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("synthetic-secret"));
        }
    }

    #[test]
    fn classroom_application_rejection_refuses_without_replacing_original() {
        let fixture = Fixture::new();
        let mut targets = 0;
        let server = Server::new(move |socket, _| {
            targets += 1;
            let body = if targets == 1 {
                CLASSROOM_TEST_BODY
            } else {
                br#"{"code":401,"msg":"private rejection detail"}"#
            };
            reply(socket, 200, "Content-Type: application/json\r\n", body);
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=private-test");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        client.get(&url, classroom_track).unwrap().unwrap();
        let original = client.source.load(&url).unwrap().unwrap().response;
        let refresh =
            fixture.classroom_client(CacheMode::Revalidate, &server, "session=private-test");
        let error = refresh.get(&url, classroom_track).unwrap_err();
        assert_eq!(error.code, "auth_latched");
        assert!(!error.message.contains("private rejection detail"));
        assert!(!fixture.governor().status().unwrap().safety_latched);
        let retained = refresh.source.load(&url).unwrap().unwrap().response;
        assert_eq!(retained.body, original.body);
        assert_eq!(retained.headers, original.headers);
        assert_eq!(retained.fetched_at_unix_ms, original.fetched_at_unix_ms);
        assert_eq!(
            retained.revalidated_at_unix_ms,
            original.revalidated_at_unix_ms
        );
        assert_eq!(retained.revalidation_status, original.revalidation_status);
        // No latch blocks the follow-up: the rejection is detected again on a
        // fresh request after the ordinary gap.
        assert_eq!(
            refresh.get(&url, classroom_track).unwrap_err().code,
            "auth_latched"
        );
        assert_eq!(server.count(), 3);
    }

    #[test]
    fn review_regression_non_json_session_rejection_survives_encoding_refusal() {
        const COMPRESSED: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 179, 201, 40, 201, 205, 177, 43, 174, 204, 43, 201,
            72, 45, 201, 76, 86, 40, 78, 45, 46, 206, 204, 207, 83, 40, 74, 205, 74, 77, 46, 201,
            204, 207, 179, 209, 7, 171, 0, 0, 159, 64, 111, 177, 40, 0, 0, 0,
        ];
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\nContent-Encoding: gzip\r\n",
                COMPRESSED,
            );
        });
        let client = fixture.classroom_client(
            CacheMode::PreferCache,
            &server,
            "session=synthetic-encoding-rejection",
        );
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let error = client.get(&url, classroom_track).unwrap_err();
        assert!(
            !fixture.governor().status().unwrap().safety_latched,
            "session rejection behind {}",
            error.code
        );
        assert_eq!(error.code, "auth_latched");
        assert!(client.source.load(&url).unwrap().is_none());
        // The credential-rejection cooldown observed by the refusal denies the
        // follow-up before any new request is sent; nothing durable latched.
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "cooldown"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn review_regression_challenge_header_cannot_be_filtered_into_public_fallback() {
        for header in [
            "X-Challenge: required\r\n",
            "X-Captcha: required\r\n",
            "CF-Chl-Token: required\r\n",
            "CF-Mitigated: challenge\r\n",
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(
                    socket,
                    200,
                    &format!("Content-Type: text/html\r\n{header}"),
                    b"<p>Opaque verification response</p>",
                );
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            let url = Url::parse("https://web.archive.org/cdx/search/cdx?output=json").unwrap();
            let error = client
                .get(&url, false, |response| {
                    if crate::announcements::is_safe_public_fallback(response) {
                        Ok(crate::announcements::html_fallback(
                            response,
                            "announcements_list",
                            "sse",
                            "synthetic_selector_drift",
                        ))
                    } else {
                        Err(Error::new("unavailable", "Unsafe public response."))
                    }
                })
                .unwrap_err();
            assert_eq!(error.code, "safety_latched");
            assert!(client.load(&url).unwrap().is_none());
            assert!(!fixture.governor().status().unwrap().safety_latched);
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn classroom_empty_success_preserves_indeterminate_session_state() {
        for mime in ["application/json", "text/html"] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, 200, &format!("Content-Type: {mime}\r\n"), b"");
            });
            let client =
                fixture.classroom_client(CacheMode::PreferCache, &server, "session=empty-reply");
            seed(
                &client.source,
                CLASSROOM_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
            assert_eq!(
                client.get(&url, classroom_track).unwrap_err().code,
                "auth_latched"
            );
            assert!(!fixture.governor().status().unwrap().safety_latched);
            assert!(client.source.load(&url).unwrap().is_none());
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn classroom_admission_follows_the_body_and_never_hides_a_sign_in_page() {
        // The platform serves its native transcript envelope with an HTML
        // content type. The body decides, and the labelling drift is reported
        // rather than hidden.
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                CLASSROOM_TEST_BODY,
            )
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=fresh-metadata");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let output = client.get(&url, classroom_track).unwrap().unwrap();
        assert_eq!(output["response"]["content_type"], "text/html");
        assert_eq!(output["response"]["mime_label_matches_json"], false);
        assert_eq!(output["response"]["envelope"], "flat");
        assert_eq!(output["response"]["admission"], "response_body_shape");
        assert_eq!(output["segments"].as_array().unwrap().len(), 2);
        assert_eq!(server.count(), 1);
        assert!(!fixture.governor().status().unwrap().safety_latched);

        // A sign-in page is refused and never retained, whatever it is
        // labelled.
        let signin_fixture = Fixture::new();
        let signin_server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                b"<html><body>sign in</body></html>",
            )
        });
        let signin = signin_fixture.classroom_client(
            CacheMode::PreferCache,
            &signin_server,
            "session=sign-in-page",
        );
        seed(
            &signin.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        assert_eq!(
            signin.get(&url, classroom_track).unwrap_err().code,
            "auth_latched"
        );
        assert!(signin.source.load(&url).unwrap().is_none());
        assert!(!signin_fixture.governor().status().unwrap().safety_latched);
        assert_eq!(signin_server.count(), 1);

        let layout_fixture = Fixture::new();
        const CHANGED: &[u8] =
            br#"{"code":0,"list":[{"sub_id":"42","resource_guid":"","all_content":"layout changed"}]}"#;
        let layout_server = Server::new(|socket, _| {
            reply(socket, 200, "Content-Type: application/json\r\n", CHANGED)
        });
        let layout = layout_fixture.classroom_client(
            CacheMode::PreferCache,
            &layout_server,
            "session=layout",
        );
        seed(
            &layout.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        assert_eq!(
            layout.get(&url, classroom_track).unwrap().unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(
            layout.source.load(&url).unwrap().unwrap().response.body,
            CHANGED
        );
        assert_eq!(
            layout.get(&url, classroom_track).unwrap().unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(layout_server.count(), 1);
        assert!(!layout_fixture.governor().status().unwrap().safety_latched);
    }

    #[test]
    fn transcript_redirect_replays_the_session_only_inside_its_reviewed_scope() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("cookie: session=redirected")
            );
            if request.starts_with(
                "GET /courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42 ",
            ) {
                reply(
                    socket,
                    302,
                    "Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\n",
                    b"",
                );
            } else {
                assert!(
                    request.starts_with(
                        "GET /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json "
                    )
                );
                reply(
                    socket,
                    200,
                    "Content-Type: application/json\r\n",
                    CLASSROOM_TEST_BODY,
                );
            }
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=redirected");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let output = client.get(&url, classroom_track).unwrap().unwrap();
        assert_eq!(output["result"], "selected_track_observed");
        assert_eq!(output["segments"].as_array().unwrap().len(), 2);
        assert_eq!(server.count(), 2);
        assert!(!fixture.governor().status().unwrap().safety_latched);
        // The redirected capture persists under the request URL: the second
        // read is served without another request.
        let cached = client.get(&url, classroom_track).unwrap().unwrap();
        assert_eq!(cached["result"], "selected_track_observed");
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn transcript_redirect_must_keep_the_selected_lesson_identity() {
        for location in [
            // A redirect that silently selects another lesson must never be
            // followed: its empty track would otherwise be cached as lesson 42.
            "/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=43",
            // Anonymous landing and sign-in pages are outside the reviewed
            // transcript scope and are refused without any follow-up request.
            "/courseapi/v3/web-socket/landing",
            "/login",
            "/courseapi/v3/multi-search/get-sub-detail?sub_id=42",
            "/courseapi/v3/web-socket/search-trans-result?format=json",
            "/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42&sub_id=43",
        ] {
            let fixture = Fixture::new();
            let headers = format!("Location: {location}\r\n");
            let server = Server::new(move |socket, _| {
                reply(socket, 303, &headers, b"");
            });
            let client =
                fixture.classroom_client(CacheMode::PreferCache, &server, "session=scoped");
            seed(
                &client.source,
                CLASSROOM_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
            assert_eq!(
                client.get(&url, classroom_track).unwrap_err().code,
                "auth_latched",
                "location {location}"
            );
            assert!(client.source.load(&url).unwrap().is_none());
            assert_eq!(server.count(), 1, "location {location}");
            assert!(!fixture.governor().status().unwrap().safety_latched);
        }
    }

    #[test]
    fn transcript_redirect_challenge_or_refused_body_ends_without_a_followup() {
        for (headers, body, code) in [
            // A real challenge header is a session refusal.
            ("Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nCF-Mitigated: challenge\r\n", &b""[..], "auth_latched"),
            // The reviewed envelope's non-zero code is a real refusal.
            ("Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nContent-Type: application/json\r\n", &br#"{"code":401,"msg":"expired"}"#[..], "auth_latched"),
            // Bytes the application review cannot classify are refused with
            // an unknown classification, never reported as a challenge.
            ("Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nContent-Type: text/html\r\n", &b"<html><body>sign in</body></html>"[..], "unavailable"),
            // Multiple Locations are indeterminate; neither is chosen.
            ("Location: /login\r\nLocation: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\n", &b""[..], "unavailable"),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, 302, headers, body);
            });
            let client =
                fixture.classroom_client(CacheMode::PreferCache, &server, "session=challenged");
            seed(
                &client.source,
                CLASSROOM_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
            assert_eq!(
                client.get(&url, classroom_track).unwrap_err().code,
                code
            );
            assert!(client.source.load(&url).unwrap().is_none());
            assert_eq!(server.count(), 1);
            // The shared public-source latch is unchanged; the session refusal
            // is recorded as a challenge outcome, not a safety latch.
            assert!(!fixture.governor().status().unwrap().safety_latched);
        }

        // A refused hop's Retry-After remains durable and the refusal keeps
        // its own classification, never a converted cooldown or a retry.
        let fixture = Fixture::new();
        let server = Server::new(move |socket, _| {
            reply(
                socket,
                302,
                "Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nRetry-After: 60\r\nContent-Type: text/html\r\n",
                b"<html><body>sign in</body></html>",
            );
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=hop-cooldown");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "unavailable"
        );
        let state = fixture.governor().status().unwrap();
        assert!(state.cooldown_wait > Duration::from_secs(50));
        assert!(!state.safety_latched);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn transcript_redirect_checks_each_hop_against_the_loaded_robots_policy() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                302,
                "Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\n",
                b"",
            );
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=robots-hop");
        // The initial URL is allowed, but the exact followed target is not.
        // The decision must reuse this loaded policy without a robots fetch.
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42\nDisallow: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "robots_denied"
        );
        assert!(client.source.load(&url).unwrap().is_none());
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn transcript_redirect_never_adopts_or_leaks_a_newly_issued_cookie() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            // The issued value is a synthetic fixture credential, not a real one.
            assert!(request.to_ascii_lowercase().contains("cookie: session=issued"));
            reply(
                socket,
                302,
                "Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nSet-Cookie: rotated=synthetic-issued-value; Path=/; HttpOnly\r\n",
                br#"{"code":0,"msg":"","total":0,"list":[],"echo":"synthetic-issued-value"}"#,
            );
        });
        let client = fixture.classroom_client(CacheMode::PreferCache, &server, "session=issued");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        let error = client.get(&url, classroom_track).unwrap_err();
        // A credential echo is an integrity violation, not a fabricated
        // challenge or an authentication refusal.
        assert_eq!(error.code, "unavailable");
        assert!(!error.message.contains("synthetic-issued-value"));
        assert!(client.source.load(&url).unwrap().is_none());
        // No follow-up: the issued cookie is neither adopted nor retransmitted.
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn issued_cookie_guard_retains_the_untrimmed_value() {
        let mut issued = IssuedCookies::new();
        issued.absorb(Some("sid= abc; Path=/"));
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, " abc");
        assert!(issued.echoed(encoded.as_bytes()));
    }

    #[test]
    fn issued_cookie_guard_fails_closed_on_lossy_or_exhausted_history() {
        let mut undecodable = IssuedCookies::new();
        undecodable.absorb(None);
        assert!(undecodable.overflowed());
        assert!(undecodable.echoed(b""));

        let mut count = IssuedCookies::new();
        for index in 0..MAX_ISSUED_COOKIES {
            count.absorb(Some(&format!("sid={index}; Path=/")));
        }
        assert!(!count.overflowed());
        count.absorb(Some("sid=overflow; Path=/"));
        assert!(count.overflowed());

        let mut bytes = IssuedCookies::new();
        bytes.absorb(Some(&format!(
            "sid={}; Path=/",
            "x".repeat(MAX_ISSUED_COOKIE_BYTES)
        )));
        assert!(bytes.overflowed());
    }

    #[test]
    fn issued_cookie_guard_screens_numeric_projection() {
        let mut issued = IssuedCookies::new();
        issued.absorb(Some("sid=1000.0; Path=/"));
        assert!(issued.echoed_value(&serde_json::json!(1000.0)));
    }

    #[test]
    fn transcript_redirect_guard_screens_terminal_body_metadata_and_projection() {
        // The guard spans the entire chain: a cookie issued on an early hop
        // must still refuse a clean final 200 whose transcript body, decoded
        // JSON text or retained MIME parameter echoes it. Two alternating
        // reviewed query orders prove the bound is not a per-hop reset.
        for echo in ["text", "mime", "pair"] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, request| {
                if request.starts_with(
                    "GET /courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42 ",
                ) {
                    reply(
                        socket,
                        302,
                        "Location: /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json\r\nSet-Cookie: rotated=synthetic-chain-value; Path=/; HttpOnly\r\n",
                        b"",
                    );
                } else {
                    assert!(request.starts_with(
                        "GET /courseapi/v3/web-socket/search-trans-result?sub_id=42&format=json "
                    ));
                    let (content_type, body): (&str, Vec<u8>) = match echo {
                        "text" => (
                            "application/json",
                            br#"{"code":0,"msg":"","total":1,"list":[{"sub_id":"42","resource_guid":"","all_content":[{"BeginSec":0,"EndSec":1,"Text":"synthetic-chain-value","TransText":""}],"trans_content":""}]}"#.to_vec(),
                        ),
                        "mime" => (
                            "application/json; note=synthetic-chain-value",
                            CLASSROOM_TEST_BODY.to_vec(),
                        ),
                        // The complete name=value pair is a distinct carrier:
                        // a base64 echo of the pair alone must also be caught.
                        _ => (
                            "application/json",
                            br#"{"code":0,"msg":"","total":1,"list":[{"sub_id":"42","resource_guid":"","all_content":[{"BeginSec":0,"EndSec":1,"Text":"cm90YXRlZD1zeW50aGV0aWMtY2hhaW4tdmFsdWU=","TransText":""}],"trans_content":""}]}"#.to_vec(),
                        ),
                    };
                    reply(
                        socket,
                        200,
                        &format!("Content-Type: {content_type}\r\n"),
                        &body,
                    );
                }
            });
            let client =
                fixture.classroom_client(CacheMode::PreferCache, &server, "session=chain-guard");
            seed(
                &client.source,
                CLASSROOM_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
            let error = client.get(&url, classroom_track).unwrap_err();
            assert_eq!(error.code, "unavailable", "echo {echo}");
            assert!(!error.message.contains("synthetic-chain-value"));
            assert!(client.source.load(&url).unwrap().is_none(), "echo {echo}");
            // The terminal 200 was actually reached: the guard is not merely
            // refusing the issuing hop.
            assert_eq!(server.count(), 2, "echo {echo}");
        }
    }

    #[test]
    fn transcript_redirect_to_another_origin_or_scheme_keeps_auth_latched() {
        for location in [
            "https://sso.buaa.edu.cn/login",
            "http://classroom.msa.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42",
            "https://classroom.msa.buaa.edu.cn:8443/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42",
            "https://user:pw@classroom.msa.buaa.edu.cn/courseapi/v3/web-socket/search-trans-result?format=json&sub_id=42",
            "//sso.buaa.edu.cn/login",
        ] {
            let fixture = Fixture::new();
            let headers = format!("Location: {location}\r\n");
            let server = Server::new(move |socket, _| {
                reply(socket, 302, &headers, b"");
            });
            let client =
                fixture.classroom_client(CacheMode::PreferCache, &server, "session=follows");
            seed(
                &client.source,
                CLASSROOM_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
            assert_eq!(
                client.get(&url, classroom_track).unwrap_err().code,
                "auth_latched"
            );
            assert!(client.source.load(&url).unwrap().is_none());
            assert_eq!(server.count(), 1);
            assert!(!fixture.governor().status().unwrap().safety_latched);
        }
    }

    #[test]
    fn transcript_redirect_to_a_sign_in_page_keeps_auth_latched() {
        let fixture = Fixture::new();
        let server = Server::new(move |socket, _| {
            reply(socket, 302, "Location: /login\r\n", b"");
        });
        let client = fixture.classroom_client(CacheMode::PreferCache, &server, "session=signin");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "auth_latched"
        );
        assert!(client.source.load(&url).unwrap().is_none());
        // The login target is outside the reviewed transcript scope, so no
        // anonymous follow-up is sent at all.
        assert_eq!(server.count(), 1);
        assert!(!fixture.governor().status().unwrap().safety_latched);
    }

    #[test]
    fn transcript_redirect_chains_stay_bounded_and_other_session_routes_still_refuse() {
        let fixture = Fixture::new();
        let mut hop = 0usize;
        let server = Server::new(move |socket, request| {
            // The initial URL already carries format=json&sub_id=42, so the
            // first hop must use the other reviewed order before alternating;
            // otherwise *next != current ends the chain immediately. Both
            // targets stay inside the transcript scope and keep the selected
            // lesson identity.
            let next = if hop % 2 == 0 {
                "sub_id=42&format=json"
            } else {
                "format=json&sub_id=42"
            };
            hop += 1;
            assert!(
                request.starts_with("GET /courseapi/v3/web-socket/search-trans-result?")
            );
            reply(
                socket,
                302,
                &format!("Location: /courseapi/v3/web-socket/search-trans-result?{next}\r\n"),
                b"",
            );
        });
        let client =
            fixture.classroom_client(CacheMode::PreferCache, &server, "session=loop-chain");
        seed(
            &client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let url = Url::parse(CLASSROOM_TEST_URL).unwrap();
        assert_eq!(
            client.get(&url, classroom_track).unwrap_err().code,
            "auth_latched"
        );
        assert!(client.source.load(&url).unwrap().is_none());
        assert_eq!(server.count(), 1 + MAX_TRANSCRIPT_REDIRECTS);
        assert!(!fixture.governor().status().unwrap().safety_latched);

        // The bounded follow is scoped to the transcript endpoint: the other
        // session-bound classroom reads keep refusing redirects outright.
        let source_fixture = Fixture::new();
        let source_server = Server::new(|socket, _| {
            reply(
                socket,
                302,
                "Location: /courseapi/v3/multi-search/get-sub-detail?sub_id=42\r\n",
                b"",
            );
        });
        let source_client = source_fixture.classroom_client(
            CacheMode::PreferCache,
            &source_server,
            "session=source-only",
        );
        seed(
            &source_client.source,
            CLASSROOM_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let source_url = Url::parse(
            "https://classroom.msa.buaa.edu.cn/courseapi/v3/multi-search/get-sub-detail?sub_id=42",
        )
        .unwrap();
        let error = source_client
            .get_source(&source_url, |response| {
                crate::recordings::subtitles::validate_http_application(&response.body)
            })
            .unwrap_err();
        assert_eq!(error.code, "auth_latched");
        assert_eq!(source_server.count(), 1);
        assert!(!source_fixture.governor().status().unwrap().safety_latched);
    }

    fn seed_spoc_html(client: &ArchiveClient, body: &[u8]) {
        seed(client, SPOC_ENTRY_URL, body, false);
        let url = Url::parse(SPOC_ENTRY_URL).unwrap();
        let mut entry = client.load(&url).unwrap().unwrap();
        entry
            .response
            .headers
            .insert("content-type".into(), "text/html; charset=utf-8".into());
        client.save(&entry).unwrap();
    }

    #[test]
    fn spoc_script_is_entry_bound_private_and_refreshes_only_the_selected_source() {
        const SCRIPT_URL: &str = "https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js";
        const ENTRY: &[u8] = br#"<script src="js/app.12345678.js"></script>"#;
        const SCRIPT: &[u8] = b"globalThis.fixtureValue = 'private synthetic source';";
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(
                request.starts_with("GET /spocnew/js/app.12345678.js ")
                    || request.starts_with("GET /spocnew/ ")
            );
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            if request.starts_with("GET /spocnew/ ") {
                reply(
                    socket,
                    200,
                    "Content-Type: text/html; charset=utf-8\r\n",
                    ENTRY,
                );
            } else {
                reply(
                    socket,
                    200,
                    "Content-Type: application/javascript; charset=utf-8\r\n",
                    SCRIPT,
                );
            }
        });
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        seed_spoc_html(&client, ENTRY);
        seed(
            &client,
            SPOC_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared =
            Url::parse("https://spoc.buaa.edu.cn/spocnew/js/other.12345678.js").unwrap();
        assert_eq!(
            crate::spoc::script_with_client(client, CacheMode::PreferCache, &undeclared)
                .unwrap_err()
                .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse(SCRIPT_URL).unwrap();
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        let first =
            crate::spoc::script_with_client(client, CacheMode::PreferCache, &target).unwrap();
        assert_eq!(first["script"]["body_sha256"], hash(SCRIPT));
        assert_eq!(first["source_entry"]["body_sha256"], hash(ENTRY));
        assert_eq!(first["declaration"]["listed_src"], "js/app.12345678.js");
        assert!(!first.to_string().contains("fixtureValue"));
        let client = fixture.spoc_client(CacheMode::Offline, &server);
        let replayed =
            crate::spoc::script_with_client(client, CacheMode::Offline, &target).unwrap();
        assert_eq!(
            replayed["script"]["body_sha256"],
            first["script"]["body_sha256"]
        );
        assert_eq!(replayed["script"]["retrieval"]["cache_status"], "hit");
        assert_eq!(server.count(), 1);
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        let refreshed =
            crate::spoc::script_with_client(client, CacheMode::Revalidate, &target).unwrap();
        assert_eq!(refreshed["script"]["retrieval"]["cache_status"], "hit");
        assert_eq!(
            refreshed["source_entry"]["retrieval"]["cache_status"],
            "revalidated"
        );
        assert_eq!(
            refreshed["script"]["body_sha256"],
            first["script"]["body_sha256"]
        );
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn spoc_non_javascript_response_does_not_poison_the_offline_script_cache() {
        const SCRIPT_URL: &str = "https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js";
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /spocnew/js/app.12345678.js "));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                b"<html>not a script</html>",
            );
        });
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        seed_spoc_html(&client, br#"<script src="js/app.12345678.js"></script>"#);
        seed(
            &client,
            SPOC_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let target = Url::parse(SCRIPT_URL).unwrap();
        assert_eq!(
            crate::spoc::script_with_client(client, CacheMode::PreferCache, &target)
                .unwrap_err()
                .code,
            "unavailable"
        );
        let client = fixture.spoc_client(CacheMode::Offline, &server);
        assert_eq!(
            crate::spoc::script_with_client(client, CacheMode::Offline, &target)
                .unwrap_err()
                .code,
            "offline_miss"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn spoc_refresh_rejects_a_retired_declaration_without_replaying_retained_script_bytes() {
        const SCRIPT_URL: &str = "https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js";
        const SCRIPT: &[u8] = b"globalThis.syntheticSource = true;";
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /spocnew/ "));
            // The current entry bytes no longer declare the selected script:
            // the declaration retired and the retained bytes are never replayed.
            reply(
                socket,
                200,
                "Content-Type: text/html; charset=utf-8\r\n",
                br#"<script src="js/app.99999999.js"></script>"#,
            );
        });
        let client = fixture.spoc_client(CacheMode::Offline, &server);
        seed_spoc_html(&client, br#"<script src="js/app.12345678.js"></script>"#);
        seed(
            &client,
            SPOC_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed(&client, SCRIPT_URL, SCRIPT, true);
        let target = Url::parse(SCRIPT_URL).unwrap();
        let mut original = client.load(&target).unwrap().unwrap();
        original
            .response
            .headers
            .insert("content-type".into(), "application/javascript".into());
        client.save(&original).unwrap();
        let before = crate::spoc::script_with_client(client, CacheMode::Offline, &target).unwrap();
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        assert_eq!(
            crate::spoc::script_with_client(client, CacheMode::Revalidate, &target)
                .unwrap_err()
                .code,
            "unsupported"
        );
        let client = fixture.spoc_client(CacheMode::Offline, &server);
        let after = crate::spoc::script_with_client(client, CacheMode::Offline, &target).unwrap();
        assert_eq!(after["script"], before["script"]);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn spoc_entry_without_html_mime_cannot_authorize_a_script_fetch() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: application/javascript\r\n",
                b"synthetic source",
            );
        });
        let client = fixture.spoc_client(CacheMode::PreferCache, &server);
        seed(
            &client,
            SPOC_ENTRY_URL,
            br#"<script src="js/app.12345678.js"></script>"#,
            false,
        );
        seed(
            &client,
            SPOC_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let target = Url::parse("https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js").unwrap();
        // A missing entry media type cannot authorize a script fetch: the
        // observation degrades with the exact entry facts instead of claiming
        // a verified JavaScript snapshot.
        let snapshot =
            crate::spoc::script_with_client(client, CacheMode::PreferCache, &target).unwrap();
        assert_eq!(snapshot["result"], "script_unverified");
        assert_eq!(snapshot["fallback_reason"], "entry_mime_missing");
        assert_eq!(snapshot["script"], serde_json::Value::Null);
        assert_eq!(snapshot["raw_evidence"]["scope"], "entry");
        assert_eq!(snapshot["raw_evidence"]["raw_withheld"], true);
        assert_eq!(
            snapshot["raw_evidence"]["raw_withheld_reason"],
            "private_public_source_bytes"
        );
        assert_eq!(server.count(), 0);
    }

    fn seed_ic_sources(client: &ArchiveClient) {
        for (url,body) in [
            (IC_ROOT_URL,br#"<a href="tzgg.htm">Fixture notices</a>"# as &[u8]),
            (IC_NOTICES_URL,br#"<title>Fixture notices</title><div class="fl1"><ul class="lt18"><li><a class="a" href="info/1042/42.htm"><h4>Fixture policy</h4></a></li></ul></div>"# as &[u8]),
        ] {
            seed(client,url,body,false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(),"text/html".into());
            client.save(&entry).unwrap();
        }
        seed(client, IC_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
    }

    #[test]
    fn ic_article_selection_and_refresh_do_not_fetch_discovery_sources() {
        const ARTICLE: &[u8] = br#"<h2>Sidebar</h2><div class="ar_tit"><h3>Fixture policy</h3><div class="con"><p>Fixture date unavailable</p></div></div><div class="v_news_content"><p>Source paragraph.</p></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1042/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(socket, 200, "Content-Type: text/html\r\n", ARTICLE);
        });
        let client = fixture.ic_client(CacheMode::PreferCache, &server);
        seed_ic_sources(&client);
        let undeclared = Url::parse("https://ic.buaa.edu.cn/info/1042/99.htm").unwrap();
        assert_eq!(
            crate::announcements::ic::article_with_client(
                client,
                CacheMode::PreferCache,
                &undeclared,
                1,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://ic.buaa.edu.cn/info/1042/42.htm").unwrap();
        let client = fixture.ic_client(CacheMode::PreferCache, &server);
        let first = crate::announcements::ic::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(first["title"], "Fixture policy");
        assert_eq!(
            first["body_paragraphs"],
            serde_json::json!(["Source paragraph."])
        );
        assert_eq!(first["source_listing"]["cache_status"], "hit");
        assert_eq!(server.count(), 1);
        let client = fixture.ic_client(CacheMode::Offline, &server);
        let cached = crate::announcements::ic::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(cached["retrieval"]["response_body_sha256"], hash(ARTICLE));
        assert_eq!(cached["retrieval"]["cache_status"], "hit");
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn ic_layout_drift_remains_an_error_but_reuses_the_retained_html_offline() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1042/42.htm "));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                b"<title>Changed layout</title>",
            );
        });
        let client = fixture.ic_client(CacheMode::PreferCache, &server);
        seed_ic_sources(&client);
        let target = Url::parse("https://ic.buaa.edu.cn/info/1042/42.htm").unwrap();
        assert_eq!(
            crate::announcements::ic::article_with_client(
                client,
                CacheMode::PreferCache,
                &target,
                1,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unavailable"
        );
        let client = fixture.ic_client(CacheMode::Offline, &server);
        assert_eq!(
            crate::announcements::ic::article_with_client(
                client,
                CacheMode::Offline,
                &target,
                1,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unavailable"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn aviation_target_present_unsafe_listing_is_refused_before_cache_save() {
        const BODY: &[u8] = br#"<title>Fixture notices</title><form><input type="password" name="password"><input type="hidden" name="csrf_token" value="synthetic"></form><div class="body mh"><div class="moudle"><div class="right"><div class="items"><div class="item"><div class="r"><a href="../info/1061/42.htm"><div class="title">Fixture policy</div></a></div></div></div></div></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /gkgs.htm "));
            reply(socket, 200, "Content-Type: text/html\r\n", BODY);
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Aviation;
        seed(
            &client,
            AVIATION_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed_college_html(
            &client,
            AVIATION_ROOT_URL,
            "<a href=\"gkgs.htm\">Fixture public notices</a>".as_bytes(),
        );
        let target = Url::parse("https://aviation.buaa.edu.cn/info/1061/42.htm").unwrap();
        let error = crate::announcements::aviation::article_with_client(
            client,
            CacheMode::PreferCache,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap_err();
        assert_eq!(error.code, "unavailable");

        let mut offline = fixture.client(CacheMode::Offline, &server);
        offline.profile = SourceProfile::Aviation;
        let source = Url::parse(AVIATION_PUBLIC_NOTICES_URL).unwrap();
        assert!(offline.load(&source).unwrap().is_none());
        assert_eq!(
            offline.snapshot(&source, false).unwrap_err().code,
            "offline_miss"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn aviation_article_uses_advertised_source_page_and_refreshes_only_the_target() {
        const ARTICLE: &[u8] = br#"<div class="body mh"><div class="moudle"><div class="right"><div class="items"><div><form><div class="title">Fixture policy</div><div class="v_news_content"><p>Source policy paragraph.</p></div></form></div></div></div></div></div><div class="mbody ph"><div class="items"><form><div class="v_news_content"><p>Not extra prose.</p></div></form></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1061/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(socket, 200, "Content-Type: text/html\r\n", ARTICLE);
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Aviation;
        for (url, body) in [
            (AVIATION_ROOT_URL, br#"<a href="gkgs.htm">Fixture public notices</a>"# as &[u8]),
            (AVIATION_PUBLIC_NOTICES_URL, br#"<div class="pb_sys_common"><span class="p_no"><a href="gkgs/7.htm">2</a></span></div>"# as &[u8]),
            ("https://aviation.buaa.edu.cn/gkgs/7.htm", br#"<title>Fixture notices</title><div class="body mh"><div class="moudle"><div class="right"><div class="items"><div class="item"><div class="r"><a href="../info/1061/42.htm"><div class="title">Fixture policy</div></a></div></div></div></div></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(
            &client,
            AVIATION_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared = Url::parse("https://aviation.buaa.edu.cn/info/1061/99.htm").unwrap();
        assert_eq!(
            crate::announcements::aviation::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://aviation.buaa.edu.cn/info/1061/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Aviation;
        let output = crate::announcements::aviation::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Fixture policy");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://aviation.buaa.edu.cn/gkgs/7.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Aviation;
        let cached = crate::announcements::aviation::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(cached["retrieval"]["response_body_sha256"], hash(ARTICLE));
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn beijing_article_refreshes_only_the_source_advertised_target() {
        const ARTICLE: &str = r#"<div class="ny-right"><form><div class="art-main"><div class="art-tit"><h3>Fixture policy</h3><p><span class="date">日期：2026年9月22日</span></p></div><div class="art-body-box"><div id="vsb_content"><div class="v_news_content"><p>Source policy paragraph.</p></div></div></div></div></form></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1014/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Beijing;
        for (url, body) in [
            (BEIJING_ROOT_URL, br#"<a href="xwdt/gggs.htm">Fixture notices</a>"# as &[u8]),
            (BEIJING_NOTICES_URL, br#"<div class="pb_sys_common"><span class="p_no"><a href="gggs/7.htm">2</a></span></div>"# as &[u8]),
            ("https://beijing.buaa.edu.cn/xwdt/gggs/7.htm", br#"<title>Fixture notices</title><div class="ny-right"><div class="notice-list"><div><ul><li><a href="../../info/1014/42.htm"><span>2026.09.22</span><h3>Fixture policy</h3></a></li></ul></div></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(
            &client,
            BEIJING_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared = Url::parse("https://beijing.buaa.edu.cn/info/1014/99.htm").unwrap();
        assert_eq!(
            crate::announcements::beijing::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://beijing.buaa.edu.cn/info/1014/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Beijing;
        let output = crate::announcements::beijing::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Fixture policy");
        assert_eq!(output["published_at"], "2026-09-22");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://beijing.buaa.edu.cn/xwdt/gggs/7.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Beijing;
        let cached = crate::announcements::beijing::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn shenyuan_article_refreshes_only_the_declared_target_and_keeps_original_heading() {
        const ARTICLE: &str = r#"<section class="n_news_detail"><div class="ar_article_box"><form><div class="nav01"><h3>Fixture original headline</h3><h3></h3><h6><span>2026-09-29</span></h6></div><div class="ar_article" id="vsb_content_2"><div class="v_news_content"><p>Source policy paragraph.</p></div></div></form></div></section>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1083/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Shenyuan;
        for (url, body) in [
            (SHENYUAN_ROOT_URL, br#"<a href="index/tzgg.htm">Fixture notices</a>"# as &[u8]),
            (SHENYUAN_NOTICES_URL, br#"<div class="pb_sys_common"><span class="p_no"><a href="tzgg/7.htm">2</a></span></div>"# as &[u8]),
            ("https://hc.buaa.edu.cn/index/tzgg/7.htm", br#"<section class="n_zhuanti"><div id="tab_a1"><ul class="list_box_03s"><li><a class="a" href="../../info/1083/42.htm"><div class="time"><h3>29</h3><h6>2026-09</h6></div><div class="con"><h5>Fixture listing teaser</h5></div></a></li></ul></div></section>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(
            &client,
            SHENYUAN_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared = Url::parse("https://hc.buaa.edu.cn/info/1083/99.htm").unwrap();
        assert_eq!(
            crate::announcements::shenyuan::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://hc.buaa.edu.cn/info/1083/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Shenyuan;
        let output = crate::announcements::shenyuan::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Fixture original headline");
        assert_eq!(output["published_at"], "2026-09-29");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://hc.buaa.edu.cn/index/tzgg/7.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Shenyuan;
        let cached = crate::announcements::shenyuan::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(cached["title"], "Fixture original headline");
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn h3i_article_refreshes_only_declared_original_and_preserves_offline_text() {
        const ARTICLE: &str = r#"<div class="detail"><div class="fl1"><div class="wp flex"><div class="left"><div><form><div class="ar_tit"><h3>Original source headline</h3><h6><span>Count</span><span>时间：2026-10-01</span></h6></div><div class="ar_article"><div id="vsb_content_1043"><div class="v_news_content"><p>Source policy paragraph.</p></div></div></div></form></div></div></div></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1141/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::H3i;
        for (url, body) in [
            (H3I_ROOT_URL, br#"<a href="rcpy/cpgg.htm">Fixture recruitment board</a>"# as &[u8]),
            (H3I_NOTICES_URL, br#"<div class="news"><div class="fl1"><div class="wp"><ul class="list11 flex"><li><a class="a" href="../info/1141/42.htm"><div class="time"><h3>10-01</h3><h6>2026</h6></div><div class="rr"><h4 class="h4s2">Distinct listing teaser</h4></div></a></li></ul></div></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(&client, H3I_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
        let undeclared = Url::parse("https://h3i.buaa.edu.cn/info/1141/99.htm").unwrap();
        assert_eq!(
            crate::announcements::h3i::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                1,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://h3i.buaa.edu.cn/info/1141/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::H3i;
        let output = crate::announcements::h3i::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Original source headline");
        assert_eq!(output["published_at"], "2026-10-01");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::H3i;
        let cached = crate::announcements::h3i::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            1,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(cached["title"], "Original source headline");
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn zfai_article_refreshes_only_declared_original_from_selected_source_page() {
        const ARTICLE: &str = r#"<div class="detail"><div class="fl1"><div class="wp flex"><div class="left"><form><div class="ar_tit"><h3>Original source headline</h3><h6><span>Count</span><span>时间：2026-09-14</span></h6></div><div class="ar_article"><div id="vsb_content_1001"><div class="v_news_content"><p>Source policy paragraph.</p></div></div></div></form></div></div></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1196/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Zfai;
        for (url, body) in [
            (ZFAI_ROOT_URL, br#"<a href="xxgg1.htm">Fixture information board</a>"# as &[u8]),
            (ZFAI_NOTICES_URL, br#"<div class="pagebar"><span class="p_no"><a href="xxgg1/8.htm">2</a></span></div>"# as &[u8]),
            ("https://zfai.buaa.edu.cn/xxgg1/8.htm", br#"<div class="news"><div class="fl1"><div class="wp"><ul class="list11 flex"><li><a class="a" href="../info/1196/42.htm"><div class="time"><h3>09-14</h3><h6>2026</h6></div><div class="rr"><h4 class="h4s2">Distinct listing teaser</h4><p class="ps3">Distinct source excerpt</p></div></a></li></ul></div></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(
            &client,
            ZFAI_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared = Url::parse("https://zfai.buaa.edu.cn/info/1196/99.htm").unwrap();
        assert_eq!(
            crate::announcements::zfai::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://zfai.buaa.edu.cn/info/1196/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Zfai;
        let output = crate::announcements::zfai::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Original source headline");
        assert_eq!(output["published_at"], "2026-09-14");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://zfai.buaa.edu.cn/xxgg1/8.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Zfai;
        let cached = crate::announcements::zfai::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(cached["title"], "Original source headline");
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Source policy paragraph."])
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn iiif_article_refreshes_only_declared_original_from_selected_page() {
        const ARTICLE: &str = r#"<div class="main"><div class="kuaiXun"><div class="kuaiXun-con"><form><div class="title"><h3>Original source title</h3><div>[发表时间]：2026-09-09</div></div><div class="single-content" id="vsb_content"><div class="v_news_content"><p>Original source paragraph.</p><img src="poster.png"></div></div></form></div></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1186/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Iiif;
        for (url, body) in [
            (IIIF_ROOT_URL, br#"<a href="xwgg/tzgg.htm">Fixture notice board</a>"# as &[u8]),
            (IIIF_NOTICES_URL, br#"<div class="main"><div class="wape-right"><div class="pb_sys_common"><span class="p_no"><a href="tzgg/8.htm">2</a></span></div></div></div>"# as &[u8]),
            ("https://iiif.buaa.edu.cn/xwgg/tzgg/8.htm", br#"<div class="main"><div class="wape-right"><ul class="ss"><li><a href="../../info/1186/42.htm">Distinct listing heading</a><span>2026-09-09</span></li></ul></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(
            &client,
            IIIF_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        let undeclared = Url::parse("https://iiif.buaa.edu.cn/info/1186/99.htm").unwrap();
        assert_eq!(
            crate::announcements::iiif::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://iiif.buaa.edu.cn/info/1186/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Iiif;
        let output = crate::announcements::iiif::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Original source title");
        assert_eq!(output["published_at"], "2026-09-09");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Original source paragraph."])
        );
        assert_eq!(output["result"], "partial_text");
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://iiif.buaa.edu.cn/xwgg/tzgg/8.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Iiif;
        let cached = crate::announcements::iiif::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(cached["title"], "Original source title");
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Original source paragraph."])
        );
        assert_eq!(cached["result"], "partial_text");
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn mse_article_refreshes_only_board_declared_original_from_advertised_page() {
        const ARTICLE: &str = r#"<div class="nymain"><div class="w16"><div class="ny-right"><form><div class="art-main"><div class="art-tit"><h3>Original source title</h3><p><span class="date">日期：2026年09月21日</span></p></div><div class="art-body-box"><div class="art-body"><div class="ar_article" id="vsb_content"><div class="v_news_content"><table><tr><td>Unextracted source cell.</td></tr></table><p>Original source paragraph.</p></div></div></div></div></div></form></div></div></div>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1058/42.htm "));
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                ARTICLE.as_bytes(),
            );
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Mse;
        for (url, body) in [
            (MSE_ROOT_URL, br#"<a href="xwdt/gggs.htm">Fixture notice board</a>"# as &[u8]),
            (MSE_NOTICES_URL, br#"<div class="nymain"><div class="ny-right"><div class="notice-list"><div><div class="pagestyle"><span class="p_no"><a href="gggs/8.htm">2</a></span></div></div></div></div></div>"# as &[u8]),
            ("https://mse.buaa.edu.cn/xwdt/gggs/8.htm", br#"<div class="nymain"><div class="w16"><div class="ny-right"><div class="notice-list"><div><ul><li><a href="../../info/1061/41.htm"><h3>Different listed category</h3></a></li><li><a href="../../info/1058/42.htm"><span>2026.09.21</span><h3>Distinct listing teaser</h3></a></li></ul></div></div></div></div></div>"# as &[u8]),
        ] {
            seed(&client, url, body, false);
            let mut entry = client.load(&Url::parse(url).unwrap()).unwrap().unwrap();
            entry.response.headers.insert("content-type".into(), "text/html".into());
            client.save(&entry).unwrap();
        }
        seed(&client, MSE_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
        let undeclared = Url::parse("https://mse.buaa.edu.cn/info/1058/99.htm").unwrap();
        assert_eq!(
            crate::announcements::mse::article_with_client(
                client,
                CacheMode::Revalidate,
                &undeclared,
                2,
                serde_json::json!({})
            )
            .unwrap_err()
            .code,
            "unsupported"
        );
        assert_eq!(server.count(), 0);
        let target = Url::parse("https://mse.buaa.edu.cn/info/1058/42.htm").unwrap();
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        client.profile = SourceProfile::Mse;
        let output = crate::announcements::mse::article_with_client(
            client,
            CacheMode::Revalidate,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(output["title"], "Original source title");
        assert_eq!(output["published_at"], "2026-09-21");
        assert_eq!(
            output["body_paragraphs"],
            serde_json::json!(["Original source paragraph."])
        );
        assert_eq!(output["result"], "full_text");
        assert_eq!(
            output["body_tables"][0]["rows"][0]["cells"],
            serde_json::json!([{"header":false,"text":"Unextracted source cell."}])
        );
        assert_eq!(
            output["source_listing"]["source_url"],
            "https://mse.buaa.edu.cn/xwdt/gggs/8.htm"
        );
        assert_eq!(server.count(), 1);
        let mut client = fixture.client(CacheMode::Offline, &server);
        client.profile = SourceProfile::Mse;
        let cached = crate::announcements::mse::article_with_client(
            client,
            CacheMode::Offline,
            &target,
            2,
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            cached["retrieval"]["response_body_sha256"],
            hash(ARTICLE.as_bytes())
        );
        assert_eq!(
            cached["body_paragraphs"],
            serde_json::json!(["Original source paragraph."])
        );
        assert_eq!(cached["body_tables"], output["body_tables"]);
        assert_eq!(cached["result"], "full_text");
        assert_eq!(server.count(), 1);
    }

    #[test]

    fn offline_and_prefer_cache_make_no_observation_or_governor_state() {
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("offline operation contacted the network"));
        let mut client = fixture.client(CacheMode::Offline, &server);
        let target = Url::parse(TARGET).unwrap();
        assert_eq!(
            client.snapshot(&target, true).unwrap_err().code,
            "offline_miss"
        );
        seed(&client, TARGET, b"original bytes", true);
        for mode in [CacheMode::Offline, CacheMode::PreferCache] {
            client.mode = mode;
            let response = client.snapshot(&target, true).unwrap();
            assert_eq!(response.body, b"original bytes");
            assert_eq!(response.cache_status, CacheStatus::Hit);
        }
        for url in [
            "http://web.archive.org/web/x",
            "https://example.org/web/x",
            "https://web.archive.org:444/web/x",
            "https://u:p@web.archive.org/web/x",
            "https://web.archive.org/web/x#fragment",
            "https://web.archive.org/save/x",
        ] {
            assert_eq!(
                client
                    .snapshot(&Url::parse(url).unwrap(), false)
                    .unwrap_err()
                    .code,
                "egress_denied"
            );
        }
        assert_eq!(server.count(), 0);
        assert!(!fixture.0.join("governor").exists());
    }

    #[test]
    fn real_get_checks_robots_and_observes_the_full_shared_gap() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            if request.starts_with("GET /robots.txt ") {
                reply(socket, 404, "", b"missing policy");
            } else {
                assert!(request.starts_with("GET /web/20240102030405id_/"));
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("accept-encoding: identity\r\n")
                );
                assert!(!request.to_ascii_lowercase().contains("cookie:"));
                reply(
                    socket,
                    200,
                    "ETag: \"first\"\r\nSet-Cookie: ignored=yes\r\n",
                    b"\0original\xff",
                );
            }
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        let target = Url::parse(TARGET).unwrap();
        let first = client.snapshot(&target, true).unwrap();
        assert_eq!(first.body, b"\0original\xff");
        assert_eq!(first.sha256, hash(b"\0original\xff"));
        assert_eq!(first.cache_status, CacheStatus::Miss);
        assert!(!first.headers.contains_key("set-cookie"));
        let again = client.snapshot(&target, true).unwrap();
        assert_eq!(again.body, first.body);
        assert_eq!(again.fetched_at_unix_ms, first.fetched_at_unix_ms);
        let requests: Vec<_> = server.requests.try_iter().collect();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1].0.duration_since(requests[0].0)
                >= Duration::from_millis(crate::governor::MIN_INTERVAL_MS)
        );
    }

    #[test]
    fn directory_navigation_exception_is_projection_scoped_and_query_safe() {
        const MEMBER: &str = "<a href='https://one.buaa.edu.cn/'>One</a>";
        const NAVIGATION: &str = "<nav><a href='https://sso.example.invalid/login?service=https%3A%2F%2Fportal.example.invalid%2F'>Navigation-only-text</a></nav>";
        for (outside, member, accepted) in [
            (NAVIGATION, MEMBER, true),
            (
                "<form action='/search'><input name='q'></form>",
                MEMBER,
                true,
            ),
            (NAVIGATION, "<a href='/public?lang=en'>One</a>", true),
            ("", "<a href='/public?lang='>One</a>", true),
            (
                "<template><a href='/login'>Inert navigation</a></template>",
                MEMBER,
                true,
            ),
            (
                "<a href='/login' data-csrf-token='synthetic'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<form action='/login'><input type='password'></form>",
                MEMBER,
                false,
            ),
            ("<input name='csrf_token' hidden>", MEMBER, false),
            (
                "<base href='https://elsewhere.example.invalid/'>",
                MEMBER,
                false,
            ),
            (
                "<a href='/login?ticket=synthetic-private'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<a href='/login?token=fixture42'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<a href='/login?id_token=fixture42'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<a href='https://synthetic-user:synthetic-private@example.invalid/login'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<a href='/login?service=https%3A%2F%2Fuser%3Afixture42%40portal.example.invalid%2F'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "<a href='/login?service=%2Fcallback%3Fticket%3Dfixture42'>Navigation</a>",
                MEMBER,
                false,
            ),
            (
                "",
                "<a href='/public?passwd=synthetic-private'>One</a>",
                false,
            ),
            (
                "",
                "<a href='/public?%70asswd=synthetic-private'>One</a>",
                false,
            ),
            (
                "",
                "<a href='/public?service=https%3A%2F%2Fuser%3Afixture42%40portal.example.invalid%2F'>One</a>",
                false,
            ),
            (
                "",
                "<a href='/public?service=%2Fcallback%3Fticket%3Dfixture42'>One</a>",
                false,
            ),
            (
                "",
                "<a href='/public?token=fixture42'>One</a>",
                false,
            ),
            (
                "",
                "<a href='/public?id_token=fixture42'>One</a>",
                false,
            ),
            (
                "",
                "<span style='display:none'><a href='/login'>One</a></span>",
                false,
            ),
            (
                "",
                "<div class='kyjg-box'><div class='kyjg-tit'><h3>Nested</h3></div><div class='kyjg-bd'><a href='/login'>One</a></div></div>",
                false,
            ),
        ] {
            let body = format!(
                "<html><title>Directory</title>{outside}<div class='kyjg-box'><div class='kyjg-tit'><h3>Group</h3></div><div class='kyjg-bd'>{member}</div></div></html>"
            );
            let fixture = Fixture::new();
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /jgsz/jxkyjg02.htm "));
                reply(socket, 200, "Content-Type: text/html\r\n", body.as_bytes());
            });
            let client = fixture.organization_client(CacheMode::PreferCache, &server);
            seed(
                &client,
                ORGANIZATIONS_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let result = crate::organizations::list_with_client(&client);
            let retained = client
                .load(&Url::parse(ORGANIZATIONS_URL).unwrap())
                .unwrap();
            if accepted {
                let output = result.unwrap();
                assert_eq!(output["result"], "directory_snapshot");
                assert_eq!(output["entries"].as_array().unwrap().len(), 1);
                assert_eq!(output["entries"][0]["name"], "One");
                assert!(!output.to_string().contains("Navigation-only-text"));
                assert!(retained.is_some());
            } else {
                assert_eq!(result.unwrap_err().code, "source_refused");
                assert!(retained.is_none());
            }
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn directory_navigation_cannot_authorize_raw_fallback_or_replace_a_prior_capture() {
        const ORIGINAL: &[u8] = b"<html><title>Directory</title><div class='kyjg-box'><div class='kyjg-tit'><h3>Group</h3></div><div class='kyjg-bd'><a href='/public'>One</a></div></div></html>";
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                b"<html><title>Changed</title><a href='/login'>Navigation</a></html>",
            );
        });
        let client = fixture.organization_client(CacheMode::Revalidate, &server);
        seed(
            &client,
            ORGANIZATIONS_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed_college_html(&client, ORGANIZATIONS_URL, ORIGINAL);
        assert_eq!(
            crate::organizations::list_with_client(&client)
                .unwrap_err()
                .code,
            "source_refused"
        );
        let retained = client
            .load(&Url::parse(ORGANIZATIONS_URL).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retained.response.body, ORIGINAL);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn nested_fragment_route_credentials_never_enter_output_or_replace_a_prior_capture() {
        const ORIGINAL: &[u8] = b"<html><title>Directory</title><div class='kyjg-box'><div class='kyjg-tit'><h3>Group</h3></div><div class='kyjg-bd'><a href='/public'>One</a></div></div></html>";
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Content-Type: text/html\r\n",
                b"<html><title>Directory</title><a href='/login?service=https%3A%2F%2Fportal.example.invalid%2F%23%2Fcallback%3Fticket%3Dfixture42'>Navigation</a><div class='kyjg-box'><div class='kyjg-tit'><h3>Group</h3></div><div class='kyjg-bd'><a href='/public'>One</a></div></div></html>",
            );
        });
        let client = fixture.organization_client(CacheMode::Revalidate, &server);
        seed(
            &client,
            ORGANIZATIONS_ROBOTS_URL,
            b"User-agent: *\nAllow: /\n",
            false,
        );
        seed_college_html(&client, ORGANIZATIONS_URL, ORIGINAL);
        assert_eq!(
            crate::organizations::list_with_client(&client)
                .unwrap_err()
                .code,
            "source_refused"
        );
        let retained = client
            .load(&Url::parse(ORGANIZATIONS_URL).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retained.response.body, ORIGINAL);
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn credential_shaped_directory_fields_never_leave_the_request_or_enter_cache() {
        for (title, category, name) in [
            ("passwd=synthetic-private", "Group", "One"),
            ("Directory", "passwd=synthetic-private", "One"),
            ("Directory", "Group", "passwd=synthetic-private"),
        ] {
            let body = format!(
                "<html><title>{title}</title><div class='kyjg-box'><div class='kyjg-tit'><h3>{category}</h3></div><div class='kyjg-bd'><a href='https://one.buaa.edu.cn/'>{name}</a></div></div></html>"
            );
            let fixture = Fixture::new();
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /jgsz/jxkyjg02.htm "));
                reply(socket, 200, "Content-Type: text/html\r\n", body.as_bytes());
            });
            let client = fixture.organization_client(CacheMode::PreferCache, &server);
            seed(
                &client,
                ORGANIZATIONS_ROBOTS_URL,
                b"User-agent: *\nAllow: /\n",
                false,
            );
            let error = crate::organizations::list_with_client(&client).unwrap_err();
            assert_eq!(error.code, "source_refused");
            assert!(!error.message.contains("synthetic-private"));
            assert!(
                client
                    .load(&Url::parse(ORGANIZATIONS_URL).unwrap())
                    .unwrap()
                    .is_none()
            );
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn official_directory_profile_checks_robots_paces_and_caches() {
        const BODY: &[u8] = br#"<html><title>directory</title><div class='kyjg-box'><div class='kyjg-tit'><h3>A</h3></div><div class='kyjg-bd'><a href='https://one.buaa.edu.cn/'>One</a></div></div></html>"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(!request.to_ascii_lowercase().contains("cookie:"));
            if request.starts_with("GET /robots.txt ") {
                reply(socket, 404, "Content-Type: text/plain\r\n", b"missing");
            } else {
                assert!(request.starts_with("GET /jgsz/jxkyjg02.htm "));
                reply(
                    socket,
                    200,
                    "Content-Type: text/html; charset=utf-8\r\nETag: \"directory\"\r\n",
                    BODY,
                );
            }
        });
        let client = fixture.organization_client(CacheMode::PreferCache, &server);
        let url = Url::parse(ORGANIZATIONS_URL).unwrap();
        let count = client
            .get(&url, false, |response| {
                Ok(crate::organizations::parse_html(&response.body)?
                    .entries
                    .len())
            })
            .unwrap();
        assert_eq!(count, 1);
        let requests: Vec<_> = server.requests.try_iter().collect();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1].0.duration_since(requests[0].0)
                >= Duration::from_millis(crate::governor::MIN_INTERVAL_MS)
        );
        assert_eq!(
            client.snapshot(&url, false).unwrap().cache_status,
            CacheStatus::Hit
        );
        assert_eq!(server.count(), 2);
        for denied in [
            "https://www.buaa.edu.cn/",
            "https://www.buaa.edu.cn/jgsz/jxkyjg02.htm?unexpected=1",
            "https://dept3.buaa.edu.cn/",
        ] {
            assert_eq!(
                client
                    .snapshot(&Url::parse(denied).unwrap(), false)
                    .unwrap_err()
                    .code,
                "egress_denied"
            );
        }
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn robots_denial_and_server_failure_never_reach_the_target() {
        for (status, body, code) in [
            (
                200,
                "User-agent: buaa-cli\nDisallow: /web/\n",
                "robots_denied",
            ),
            (500, "unavailable", "http_rejected"),
            (403, "forbidden", "safety_latched"),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, request| {
                assert!(request.starts_with("GET /robots.txt "));
                reply(socket, status, "", body.as_bytes());
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            assert_eq!(
                client
                    .snapshot(&Url::parse(TARGET).unwrap(), true)
                    .unwrap_err()
                    .code,
                code
            );
            assert_eq!(server.count(), 1);
            if status == 403 {
                assert!(!fixture.governor().status().unwrap().safety_latched);
            }
        }
    }

    #[test]
    fn immutable_validation_preserves_fetch_facts_and_rejects_conflicting_bytes() {
        let fixture = Fixture::new();
        let mut request_number = 0;
        let server = Server::new(move |socket, request| {
            request_number += 1;
            let request = request.to_ascii_lowercase();
            if request_number == 1 {
                assert!(request.contains("if-none-match: \"v1\"\r\n"));
                assert!(request.contains("if-modified-since: tue, 02 jan 2024 03:04:05 gmt\r\n"));
                reply(
                    socket,
                    304,
                    "ETag: \"v2\"\r\nMemento-Datetime: Wed, 03 Jan 2024 03:04:05 GMT\r\n",
                    b"",
                );
            } else {
                assert!(request.contains("if-none-match: \"v2\"\r\n"));
                reply(
                    socket,
                    200,
                    "ETag: \"v2\"\r\n",
                    if request_number == 2 {
                        b"snapshot"
                    } else {
                        b"changed!"
                    },
                );
            }
        });
        let client = fixture.client(CacheMode::Revalidate, &server);
        seed_robots(&client);
        seed(&client, TARGET, b"snapshot", true);
        let url = Url::parse(TARGET).unwrap();
        let mut entry = client.load(&url).unwrap().unwrap();
        let original_time = entry.response.fetched_at_unix_ms;
        entry.etag = Some("\"v1\"".into());
        entry.last_modified = Some("Tue, 02 Jan 2024 03:04:05 GMT".into());
        entry
            .response
            .headers
            .insert("etag".into(), "\"v1\"".into());
        client.save(&entry).unwrap();
        for status in [304, 200] {
            let response = client.snapshot(&url, true).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body, b"snapshot");
            assert_eq!(response.fetched_at_unix_ms, original_time);
            assert_eq!(response.headers["etag"], "\"v1\"");
            assert!(!response.headers.contains_key("memento-datetime"));
            assert_eq!(response.revalidation_status, Some(status));
            assert!(response.revalidated_at_unix_ms.unwrap() >= original_time);
            assert_eq!(response.cache_status, CacheStatus::Revalidated);
        }
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "immutable_conflict"
        );
        let offline = fixture
            .client(CacheMode::Offline, &server)
            .snapshot(&url, true)
            .unwrap();
        assert_eq!(offline.body, b"snapshot");
        assert_eq!(offline.fetched_at_unix_ms, original_time);
        assert_eq!(server.count(), 3);
    }

    #[test]
    fn redirects_and_unbacked_304_do_not_issue_another_request() {
        for (status, headers, code) in [
            (302, "Location: /never\r\n", "redirect_refused"),
            (304, "", "invalid_304"),
            (200, "Content-Encoding: gzip\r\n", "unsupported_encoding"),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| reply(socket, status, headers, b""));
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            assert_eq!(
                client
                    .snapshot(&Url::parse(TARGET).unwrap(), true)
                    .unwrap_err()
                    .code,
                code
            );
            assert_eq!(server.count(), 1);
            assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
        }
    }

    #[test]
    fn body_limits_and_truncation_do_not_erase_rejection_or_cooldown() {
        for (status, headers, code, _latch, cooldown, network_failure) in [
            (200, "", "network_error", false, false, true),
            (401, "", "safety_latched", true, false, false),
            (429, "Retry-After: 60\r\n", "cooldown", false, true, false),
            (
                200,
                "CF-Mitigated: challenge\r\nRetry-After: 60\r\n",
                "safety_latched",
                true,
                true,
                false,
            ),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                // Intentionally truncated. Rejection/challenge is known before
                // any attempted body processing and must always remain durable.
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: 100\r\nConnection: close\r\n{headers}\r\nx"
                );
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            assert_eq!(
                client
                    .snapshot(&Url::parse(TARGET).unwrap(), true)
                    .unwrap_err()
                    .code,
                code
            );
            let state = fixture.governor().status().unwrap();
            assert_eq!(state.safety_latched, false);
            if cooldown {
                assert!(state.cooldown_wait > Duration::from_secs(50));
            }
            assert_eq!(
                state.consecutive_network_failures,
                u32::from(network_failure)
            );
            if network_failure {
                assert!(!state.cooldown_wait.is_zero());
            }
            assert_eq!(server.count(), 1);
        }
        for declared_length in [true, false] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                if declared_length {
                    let _ = write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        MAX_BODY + 1
                    );
                } else {
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                    let _ = socket.write_all(&vec![b'x'; MAX_BODY + 1]);
                }
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            assert_eq!(
                client
                    .snapshot(&Url::parse(TARGET).unwrap(), true)
                    .unwrap_err()
                    .code,
                "body_too_large"
            );
            assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
        }
    }

    #[test]
    fn lease_is_exclusive_until_the_response_body_finishes() {
        let fixture = Fixture::new();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = Server::new(move |socket, _| {
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")
                .unwrap();
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            socket.write_all(b"cd").unwrap();
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        let governor = fixture.governor();
        let worker = thread::spawn(move || client.snapshot(&Url::parse(TARGET).unwrap(), true));
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let competing = governor.try_acquire(RequestKind::Interactive);
        assert!(competing.is_err());
        assert!(governor.status().is_err());
        release_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap().unwrap().body, b"abcd");
        assert!(governor.status().is_ok());
    }

    #[test]
    fn identical_bytes_with_changed_capture_attribution_are_not_accepted() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                200,
                "Memento-Datetime: Wed, 03 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n",
                b"same bytes",
            );
        });
        let client = fixture.client(CacheMode::Revalidate, &server);
        seed_robots(&client);
        seed(&client, TARGET, b"same bytes", true);
        let url = Url::parse(TARGET).unwrap();
        let mut entry = client.load(&url).unwrap().unwrap();
        entry.response.headers.insert(
            "memento-datetime".into(),
            "Tue, 02 Jan 2024 03:04:05 GMT".into(),
        );
        entry.response.headers.insert(
            "link".into(),
            "<https://www.buaa.edu.cn/>; rel=\"original\"".into(),
        );
        client.save(&entry).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "immutable_conflict"
        );
        let retained = client.load(&url).unwrap().unwrap().response;
        assert_eq!(
            retained.headers["memento-datetime"],
            "Tue, 02 Jan 2024 03:04:05 GMT"
        );
        assert_eq!(retained.body, b"same bytes");
        assert_eq!(retained.revalidated_at_unix_ms, None);
    }

    #[test]
    fn stale_robots_are_rechecked_before_target_observation() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /robots.txt "));
            reply(socket, 200, "", b"User-agent: *\nDisallow: /\n");
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        let robots = Url::parse(ROBOTS_URL).unwrap();
        let mut entry = client.load(&robots).unwrap().unwrap();
        entry.response.fetched_at_unix_ms -= ROBOTS_MAX_AGE_MS;
        client.save(&entry).unwrap();
        assert_eq!(
            client
                .snapshot(&Url::parse(TARGET).unwrap(), true)
                .unwrap_err()
                .code,
            "robots_denied"
        );
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn missing_replay_facts_are_returned_but_only_attributed_capture_is_cached() {
        for (status, headers, cached) in [
            (404, "", false),
            (
                410,
                "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n",
                true,
            ),
        ] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| reply(socket, status, headers, b"gone"));
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            let url = Url::parse(TARGET).unwrap();
            let response = client.snapshot(&url, true).unwrap();
            assert_eq!(response.status, status);
            assert_eq!(response.body, b"gone");
            assert_eq!(client.load(&url).unwrap().is_some(), cached);
            assert_eq!(server.count(), 1);
        }
    }

    #[test]
    fn cache_write_failure_cannot_waive_an_observed_retry_after() {
        let fixture = Fixture::new();
        let url = Url::parse(TARGET).unwrap();
        let target = fixture.0.join("cache").join(cache_name(&url));
        let server = Server::new(move |socket, _| {
            std::os::unix::fs::symlink("missing", &target).unwrap();
            reply(socket, 200, "Retry-After: 60\r\n", b"complete response");
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_unavailable"
        );
        assert!(fixture.governor().status().unwrap().cooldown_wait > Duration::from_secs(50));
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn truncated_body_preserves_network_backoff_and_retry_after_together() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\nRetry-After: 1\r\n\r\nab").unwrap();
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        assert_eq!(
            client
                .snapshot(&Url::parse(TARGET).unwrap(), true)
                .unwrap_err()
                .code,
            "network_error"
        );
        let status = fixture.governor().status().unwrap();
        assert_eq!(status.consecutive_network_failures, 1);
        assert!(status.cooldown_wait > Duration::from_secs(29));
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn mse_cache_reload_failure_preserves_shared_network_backoff() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(request.starts_with("GET /info/1061/42.htm "));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: 10\r\n\r\nab").unwrap();
        });
        let mut client = fixture.client(CacheMode::Revalidate, &server);
        client.profile = SourceProfile::Mse;
        seed(&client, MSE_ROBOTS_URL, b"User-agent: *\nAllow: /\n", false);
        let target = Url::parse("https://mse.buaa.edu.cn/info/1061/42.htm").unwrap();
        assert_eq!(
            client.snapshot(&target, false).unwrap_err().code,
            "network_error"
        );
        let governor = fixture.governor();
        assert_eq!(governor.status().unwrap().consecutive_network_failures, 1);
        assert_eq!(server.count(), 1);

        // Expire only this isolated fixture's timers, never failure history.
        let expire_synthetic_waits = || {
            let path = fixture.0.join("governor/state.json");
            let mut state: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            state["next_request_ms"] = serde_json::json!(0);
            state["cooldown_until_ms"] = serde_json::json!(0);
            fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
        };
        expire_synthetic_waits();
        seed(&client, target.as_str(), b"retained source", false);
        client.load(&target).unwrap().unwrap();
        let cache_path = fixture.0.join("cache").join(cache_name(&target));
        fs::write(&cache_path, b"{broken cache").unwrap();
        // Deterministically simulate a cache change after get's initial load,
        // before the real fetch's under-lease re-load; no scheduling race.
        let error = client
            .fetch(
                &target,
                false,
                &governor,
                &client.http_client().unwrap(),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(error.code, "cache_invalid");
        assert_eq!(server.count(), 1);
        let retained = governor.status().unwrap();
        assert_eq!(retained.consecutive_network_failures, 1);
        assert!(!retained.request_wait.is_zero());

        fs::remove_file(cache_path).unwrap();
        expire_synthetic_waits();
        assert_eq!(
            client.snapshot(&target, false).unwrap_err().code,
            "network_error"
        );
        let next_failure = governor.status().unwrap();
        assert_eq!(next_failure.consecutive_network_failures, 2);
        assert!(next_failure.cooldown_wait > Duration::from_secs(59));
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn simultaneous_challenge_and_malformed_429_still_latch_and_cool_down() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                429,
                "CF-Mitigated: challenge\r\nRetry-After: invalid\r\n",
                b"",
            );
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        assert_eq!(
            client
                .snapshot(&Url::parse(TARGET).unwrap(), true)
                .unwrap_err()
                .code,
            "safety_latched"
        );
        let status = fixture.governor().status().unwrap();
        assert!(!status.safety_latched);
        assert!(status.cooldown_wait > Duration::from_secs(1790));
    }

    #[test]
    fn unsafe_or_tampered_cache_fails_without_network() {
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("invalid cache triggered network"));
        let client = fixture.client(CacheMode::PreferCache, &server);
        let url = Url::parse(TARGET).unwrap();
        seed(&client, TARGET, b"authentic bytes", true);
        let path = fixture.0.join("cache").join(cache_name(&url));
        let link = fixture.0.join("hardlink");
        fs::hard_link(&path, &link).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_unavailable"
        );
        fs::remove_file(&link).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_unavailable"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut stored: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["body_base64"] = serde_json::json!(STANDARD.encode(b"tampered bytes"));
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_invalid"
        );
        stored["body_base64"] = serde_json::json!(STANDARD.encode(b"authentic bytes"));
        stored["url"] = serde_json::json!("https://web.archive.org/web/other");
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_invalid"
        );
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_CACHE_BYTES + 1)
            .unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_invalid"
        );
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&link, &path).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_unavailable"
        );
        assert_eq!(server.count(), 0);
        assert!(!fixture.0.join("governor").exists());
    }

    #[test]
    fn archive_capture_redirect_is_refused_before_body_projection_and_persistence() {
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(
                socket,
                302,
                "Location: https://example.invalid/retargeted\r\n",
                b"synthetic-private-redirect-body",
            );
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        let query = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        let error = crate::archive::capture(query, &client).unwrap_err();
        assert_eq!(error.code, "redirect_refused");
        assert!(!error.message.contains("synthetic-private"));
        assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn rejected_capture_cannot_poison_a_later_valid_replay() {
        let fixture = Fixture::new();
        let mut responses = 0;
        let server = Server::new(move |socket, _| {
            responses += 1;
            if responses == 1 {
                reply(socket, 200, "", b"unattributed archive error page");
            } else {
                reply(
                    socket,
                    200,
                    "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n",
                    b"verified original bytes",
                );
            }
        });
        let mut client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        let query = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        // An unattributed body is reported as degraded evidence with its
        // exact bytes preserved, and is never retained as the official replay.
        let refused = crate::archive::capture(query, &client).unwrap();
        assert_eq!(refused["result"], "unverified_capture");
        assert_eq!(refused["fallback_reason"], "memento_attribution_invalid");
        assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
        client.mode = CacheMode::Revalidate;
        let accepted = crate::archive::capture(query, &client).unwrap();
        assert_eq!(accepted["result"], "capture_found");
        assert_eq!(
            accepted["immutable_original"]["sha256"],
            hash(b"verified original bytes")
        );
        client.mode = CacheMode::Offline;
        let cached = crate::archive::capture(query, &client).unwrap();
        assert_eq!(cached["immutable_original"], accepted["immutable_original"]);
        assert_eq!(cached["retrieval"]["cache_status"], "hit");
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn attributed_error_mementos_do_not_poison_governor_and_round_trip_cache() {
        const QUERY: &str = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        const ATTRIBUTION: &str = "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n";

        for status in [403, 429, 500, 503] {
            let fixture = Fixture::new();
            let retry_after = if status == 429 {
                "Retry-After: 3600\r\n"
            } else {
                ""
            };
            let headers = format!("{ATTRIBUTION}{retry_after}");
            let server = Server::new(move |socket, _| {
                reply(socket, status, &headers, b"archived origin error");
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);

            let first = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(first["result"], "capture_found");
            assert_eq!(first["archive_reported_http"]["status"], status);
            let state = fixture.governor().status().unwrap();
            assert!(!state.safety_latched, "status {status}");
            assert_eq!(state.cooldown_until_boottime_ms, 0, "status {status}");
            assert_eq!(state.consecutive_network_failures, 0, "status {status}");

            client.mode = CacheMode::Offline;
            let cached = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(cached["result"], "capture_found");
            assert_eq!(cached["archive_reported_http"]["status"], status);
            assert_eq!(cached["retrieval"]["cache_status"], "hit");
            assert_eq!(server.count(), 1);
        }
    }
    #[test]
    fn attributed_error_revalidation_round_trips_after_reopen() {
        const QUERY: &str = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        const ATTRIBUTION: &str = "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n";

        for status in [403, 429, 500, 503] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, status, ATTRIBUTION, b"archived origin error");
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);

            let first = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(first["result"], "capture_found");
            assert_eq!(first["archive_reported_http"]["status"], status);

            client.mode = CacheMode::Revalidate;
            let refreshed = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(refreshed["result"], "capture_found");
            assert_eq!(refreshed["archive_reported_http"]["status"], status);

            let client = fixture.client(CacheMode::Offline, &server);
            let cached = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(cached["result"], "capture_found");
            assert_eq!(cached["archive_reported_http"]["status"], status);
            assert_eq!(cached["retrieval"]["cache_status"], "hit");
            assert_eq!(server.count(), 2, "status {status}");
        }
    }

    #[test]
    fn writer_impossible_revalidation_statuses_fail_closed() {
        const MD: &str = "Tue, 02 Jan 2024 03:04:05 GMT";
        const LINK: &str = "<https://www.buaa.edu.cn/>; rel=\"original\"";
        let fixture = Fixture::new();
        let server = Server::new(|_, _| panic!("network must not run"));
        let client = fixture.client(CacheMode::Offline, &server);
        let url = Url::parse(TARGET).unwrap();
        let path = fixture.0.join("cache").join(cache_name(&url));

        // Attributed 503 entry revalidated with a different status: the writer
        // requires the revalidation response to equal the retained status.
        seed(&client, TARGET, b"archived origin error", true);
        let mut stored: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["status"] = serde_json::json!(503);
        stored["headers"]["memento-datetime"] = serde_json::json!(MD);
        stored["headers"]["link"] = serde_json::json!(LINK);
        stored["revalidated_at_unix_ms"] = serde_json::json!(1);
        stored["revalidation_status"] = serde_json::json!(403);
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_invalid"
        );

        // Plain 200 entry carrying an attributed-error revalidation status: the
        // writer can only persist a non-2xx revalidation on an attributed entry.
        seed(&client, TARGET, b"authentic bytes", true);
        let mut stored: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["revalidated_at_unix_ms"] = serde_json::json!(1);
        stored["revalidation_status"] = serde_json::json!(503);
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            client.snapshot(&url, true).unwrap_err().code,
            "cache_invalid"
        );
        assert_eq!(server.count(), 0);
    }

    #[test]
    fn unattributed_replay_errors_keep_live_service_governor_signals() {
        const QUERY: &str = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        const WRONG_DATE: &str = "Memento-Datetime: Wed, 03 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n";
        const WRONG_ORIGINAL: &str = "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://example.org/>; rel=\"original\"\r\n";
        let cases: &[(u16, &str, &str, bool, bool)] = &[
            (403, "", "safety_latched", true, false),
            (403, WRONG_DATE, "safety_latched", true, false),
            (403, WRONG_ORIGINAL, "safety_latched", true, false),
            (429, "Retry-After: 60\r\n", "cooldown", false, true),
            (
                429,
                "Retry-After: 60\r\nMemento-Datetime: Wed, 03 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n",
                "cooldown",
                false,
                true,
            ),
            (
                429,
                "Retry-After: 60\r\nMemento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://example.org/>; rel=\"original\"\r\n",
                "cooldown",
                false,
                true,
            ),
            (500, "", "http_rejected", false, false),
            (500, WRONG_DATE, "http_rejected", false, false),
            (503, "", "http_rejected", false, false),
            (503, WRONG_ORIGINAL, "http_rejected", false, false),
        ];
        for (status, headers, code, _latched, cooldown) in cases {
            let status = *status;
            let headers = *headers;
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, status, headers, b"not an attributed capture");
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            assert_eq!(
                crate::archive::capture(QUERY, &client).unwrap_err().code,
                *code,
                "status {status}, headers {headers:?}"
            );
            let state = fixture.governor().status().unwrap();
            assert_eq!(state.safety_latched, false);
            if *cooldown {
                assert!(state.cooldown_wait > Duration::from_secs(50));
            } else {
                assert_eq!(state.cooldown_until_boottime_ms, 0);
            }
            assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
            assert_eq!(server.count(), 1);
        }

        // A real challenge stays authoritative even when the response also carries
        // otherwise-valid archived-resource attribution.
        const ATTRIBUTED_CHALLENGE: &str = "CF-Mitigated: challenge\r\nRetry-After: 60\r\nMemento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n";
        let fixture = Fixture::new();
        let server = Server::new(|socket, _| {
            reply(socket, 429, ATTRIBUTED_CHALLENGE, b"challenge");
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);
        assert_eq!(
            crate::archive::capture(QUERY, &client).unwrap_err().code,
            "safety_latched"
        );
        let state = fixture.governor().status().unwrap();
        assert!(!state.safety_latched);
        assert!(state.cooldown_wait > Duration::from_secs(50));
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn replay_404_410_keep_gap_and_attributed_capture_semantics() {
        const QUERY: &str = r#"{"url":"https://www.buaa.edu.cn/","timestamp":"20240102030405"}"#;
        const ATTRIBUTION: &str = "Memento-Datetime: Tue, 02 Jan 2024 03:04:05 GMT\r\nLink: <https://www.buaa.edu.cn/>; rel=\"original\"\r\n";

        for status in [404, 410] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, status, "", b"archive query gap");
            });
            let client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            let gap = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(gap["result"], "missing_in_query_scope");
            assert_eq!(gap["retrieval"]["http"]["status"], status);
            assert!(client.load(&Url::parse(TARGET).unwrap()).unwrap().is_none());
            assert_eq!(server.count(), 1);
        }

        for status in [404, 410] {
            let fixture = Fixture::new();
            let server = Server::new(move |socket, _| {
                reply(socket, status, ATTRIBUTION, b"attributed archived error");
            });
            let mut client = fixture.client(CacheMode::PreferCache, &server);
            seed_robots(&client);
            let captured = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(captured["result"], "capture_found");
            assert_eq!(captured["archive_reported_http"]["status"], status);
            assert_eq!(
                fixture
                    .governor()
                    .status()
                    .unwrap()
                    .cooldown_until_boottime_ms,
                0
            );

            client.mode = CacheMode::Offline;
            let cached = crate::archive::capture(QUERY, &client).unwrap();
            assert_eq!(cached["result"], "capture_found");
            assert_eq!(cached["retrieval"]["cache_status"], "hit");
            assert_eq!(server.count(), 1);
        }
    }
    #[test]
    fn lookup_cursor_is_bound_to_the_query_that_minted_it() {
        const PAGE_1: &[u8] = br#"[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],["uk1","20240101000000","https://www.buaa.edu.cn/xwzx.htm","text/html","200","abc","100"],[],["uk1+20240601000000%21"]]"#;
        const PAGE_2: &[u8] = br#"[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],["uk1","20240701000000","https://www.buaa.edu.cn/xwzx.htm","text/html","200","def","120"]]"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            assert!(
                request.starts_with(
                    "GET /cdx/search/cdx?url=https%3A%2F%2Fwww.buaa.edu.cn%2Fxwzx.htm"
                ),
                "unexpected request: {request}"
            );
            if request.contains("resumeKey=") {
                reply(socket, 200, "", PAGE_2);
            } else {
                reply(socket, 200, "", PAGE_1);
            }
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);

        let first = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2 }"#,
            &client,
        )
        .unwrap();
        assert_eq!(first["next_cursor"], "uk1+20240601000000%21");
        assert_eq!(first["completeness"]["more_results"], true);
        assert_eq!(first["captures"].as_array().unwrap().len(), 1);

        let second = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2, "cursor": "uk1+20240601000000%21" }"#,
            &client,
        )
        .unwrap();
        assert_eq!(second["next_cursor"], serde_json::Value::Null);
        assert_eq!(second["captures"][0]["capture_timestamp"], "20240701000000");
        let served = server.count();

        // A cursor from a different query scope is rejected before any request.
        let cross = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 3, "cursor": "uk1+20240601000000%21" }"#,
            &client,
        )
        .unwrap_err();
        assert_eq!(cross.code, "cursor_scope_mismatch");
        assert_eq!(server.count(), served);

        // A cursor never issued for this query is rejected the same way.
        let unknown = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2, "cursor": "uk1+20240202000000%21" }"#,
            &client,
        )
        .unwrap_err();
        assert_eq!(unknown.code, "cursor_scope_mismatch");
        assert_eq!(server.count(), served);

        // The binding persists across client instances sharing the cache directory.
        let fresh = fixture.client(CacheMode::PreferCache, &server);
        let replayed = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2, "cursor": "uk1+20240601000000%21" }"#,
            &fresh,
        )
        .unwrap();
        assert_eq!(
            replayed["captures"][0]["capture_timestamp"],
            "20240701000000"
        );
        assert_eq!(server.count(), served);
    }

    #[test]
    fn cursor_scope_registry_evicts_at_the_entry_cap() {
        const PAGE_1: &[u8] = br#"[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],["uk1","20240101000000","https://www.buaa.edu.cn/xwzx.htm","text/html","200","abc","100"],[],["uk1+20240601000000%21"]]"#;
        const PAGE_2: &[u8] = br#"[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],["uk1","20240701000000","https://www.buaa.edu.cn/xwzx.htm","text/html","200","def","120"]]"#;
        let fixture = Fixture::new();
        let server = Server::new(|socket, request| {
            if request.contains("resumeKey=") {
                reply(socket, 200, "", PAGE_2);
            } else {
                reply(socket, 200, "", PAGE_1);
            }
        });
        let client = fixture.client(CacheMode::PreferCache, &server);
        seed_robots(&client);

        // Seed the registry with exactly the cap number of stale bindings.
        let mut entries = BTreeMap::new();
        for index in 0..MAX_CURSOR_SCOPE_ENTRIES {
            entries.insert(format!("seed-{index:04}"), "0".repeat(64));
        }
        let scope = serde_json::json!({ "version": 1, "entries": entries });
        let (temporary_name, mut temporary) =
            governor::create_temporary(&client.directory).unwrap();
        governor::validate_private_file(&temporary).unwrap();
        serde_json::to_writer(&mut temporary, &scope).unwrap();
        temporary.write_all(b"\n").unwrap();
        temporary.sync_all().unwrap();
        let name = CString::new(CURSOR_SCOPE_FILE).unwrap();
        // SAFETY: both names are live single components in the pinned directory.
        assert_eq!(
            unsafe {
                libc::renameat(
                    client.directory.as_raw_fd(),
                    temporary_name.as_ptr(),
                    client.directory.as_raw_fd(),
                    name.as_ptr(),
                )
            },
            0
        );

        let first = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2 }"#,
            &client,
        )
        .unwrap();
        assert_eq!(first["next_cursor"], "uk1+20240601000000%21");

        // Recording the next binding must evict the stale entries, not
        // persist an over-cap registry: the continuation verifies and
        // succeeds without a corrupt-cache rejection.
        let second = crate::archive::lookup(
            r#"{ "url": "https://www.buaa.edu.cn/xwzx.htm", "limit": 2, "cursor": "uk1+20240601000000%21" }"#,
            &client,
        )
        .unwrap();
        assert_eq!(second["captures"][0]["capture_timestamp"], "20240701000000");
    }

    #[test]
    fn bme_profile_allows_only_declared_query_shapes() {
        let root = Url::parse(BME_ROOT_URL).unwrap();
        let board = Url::parse(BME_NOTICES_URL).unwrap();
        let article =
            Url::parse("https://bme.buaa.edu.cn/newsInfo.aspx?catID=13&subcatID=46&curID=14781")
                .unwrap();
        assert!(bme_url_allowed(&root));
        assert!(bme_url_allowed(&board));
        assert!(bme_url_allowed(&article));
        for raw in [
            "https://bme.buaa.edu.cn/news.aspx?catID=13&subcatID=46",
            "https://bme.buaa.edu.cn/newsList.aspx?catID=14",
            "https://bme.buaa.edu.cn/newsList.aspx?catID=13&extra=1",
            "https://bme.buaa.edu.cn/newsInfo.aspx?catID=13&curID=14781&subcatID=46",
            "https://bme.buaa.edu.cn/newsInfo.aspx?catID=13&subcatID=46&curID=14781&x=1",
            "https://bme.buaa.edu.cn/newsInfo.aspx?catID=13&subcatID=46&curID=bad",
            "https://user:pass@bme.buaa.edu.cn/newsList.aspx?catID=13",
            "https://bme.buaa.edu.cn/newsList.aspx?catID=13#fragment",
        ] {
            assert!(!bme_url_allowed(&Url::parse(raw).unwrap()), "{raw}");
        }
    }
}
