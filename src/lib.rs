//! Agent-facing BUAA utilities and mandatory shared request-safety primitives.
//! Campus gateway code is explicit opt-in and live-unverified; archive access is also opt-in.
// The capability schemas are large literal objects; the default macro
// recursion budget cannot expand them.
#![recursion_limit = "512"]
pub mod aerospace;
pub mod agenda;
pub mod announcements;
pub mod archive;
pub mod boya;
pub mod checkin;
mod civil_time;
pub mod contribution;
pub mod coursegrading;
pub mod credits;
pub mod departments;
pub mod drift;
pub mod drive;
pub mod electricity;
pub mod enrol;
pub mod evaluation;
pub mod fengrubei;
pub mod finance;
pub mod gateway;
mod git_tree;
pub mod governor;
mod html;
pub mod ihome;
pub mod judge;
pub mod libbook;
pub mod marks;
pub mod net;
pub mod organizations;
pub mod os_lab;
pub mod physics;
pub mod physics_experiment;
pub mod physics_reference;
mod preview;
pub mod recordings;
pub mod report;
pub mod search;
pub mod shuttle;
pub mod smart;
pub mod spoc;
pub mod timed_input;
pub mod timetable;
pub mod timetable_pg;
pub mod venue;
pub mod welearn;
