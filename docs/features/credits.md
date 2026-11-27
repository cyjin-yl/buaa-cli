# Graduation credit reference checks

`buaa credits calculate` checks the School 8 economics and management general-major credit threshold for the 2020 cohort. It takes a supported `major` and a list of exact course names in `selected`. The result totals general-major courses and core courses belonging to other majors. Matching core courses stay in their own category. Duplicate selections count once, equivalent catalog rows collapse, and conflicting catalog rows fail closed.

`buaa credits school6` checks the School 6 computer science reference requirements for the 2020 cohort. It takes `cohort: "2020"` and `courses` with operator-supplied `id`, `name`, `credits`, `category`, `passed` and optional `qualifications`. An ID counts once if any consistent attempt passed. Qualifying witnesses add no extra credit. `graduation_eligibility` is always `not_verified`.

Both inputs accept an optional `catalog_scope` object with integer `school` and `cohort`. Omission uses the scope of the selected command for existing inputs. Supply the original scope when importing data with a declared school and cohort. A mismatch returns `invalid_input` with exit 2. School 8 also checks its embedded catalog declaration before calculating. School 6 accepts operator course facts under its fixed scope and cannot independently authenticate them. `buaa schema` describes both input and output shapes.

Each successful result separates three sources in `provenance`.

| Field | School 6 | School 8 |
| --- | --- | --- |
| `catalog_source` | Operator course rows. | Embedded community catalog with its declared scope and source URL. |
| `policy_source` | Pinned community description of the numerical requirements and qualifying witnesses. | Community reference for the 25-credit rule and major categories. |
| `assertion_source` | Lists assertable course attributes, passing status and four qualification fields. | Lists the assertable `major` and `selected` fields. |

`assertion_source.fields` lists the fields an operator can supply and conveys no evidence about which fields were present in this invocation. Its `field_scope` value is `assertable_fields`. Even a School 6 input with `"courses": []` produces a list containing all four qualification field names.

`policy_source.official_verification` is always `false`. The School 8 result measures the selected course list against the reference threshold. The selection carries no campus pass-status evidence.

## Deficit candidates

Each unmet requirement has a `deficits` entry with a `requirement` and `candidates`. A credit candidate can contribute toward a shortfall. Meeting the full shortfall can require multiple courses. The existing totals, category balances and qualification checks still report the amount or witness missing.

- School 8 lists remaining eligible names with `available_in_catalog: true`. These names occur unambiguously in the embedded catalog for the calculation. Catalog membership says nothing about term availability or enrolment eligibility.
- School 6 lists operator-supplied courses that have no passing attempt and would contribute to the requirement on a pass, given the supplied category and qualifications. `available_in_catalog: null` means catalog membership is unknown. An empty candidate list means the supplied rows offer no named candidate for that requirement.

## Published source evidence

Indexed official publications were checked for matching cohorts and rule scope. The two community sources continue to supply the calculator's facts and reference arithmetic.

- The School 6 course-plan PDF on the Computer Science school site has a 2017 filename. The indexed material did not establish applicability to the 2020 cohort. Beijing College's published 2022 CS plan addresses its 双培计划 population. [School 6 PDF](https://scse.buaa.edu.cn/peiyangfangan-2017.pdf) · [Beijing College 2022 plan](https://beijing.buaa.edu.cn/info/1016/2059.htm)
- The School 8 economics and management plan index and Accounting PDF surfaced 2022-cohort materials. They do not establish the School 8 2020 catalog or validate all the course names and credit values in the embedded snapshot. [School 8 plan index](https://sem.buaa.edu.cn/jxxm/bk/pyfa.htm) · [2022 Accounting PDF](https://sem.buaa.edu.cn/__local/0/90/6B/A633338BB6BF12E2D4AC6306945_1DB2AD97_DA630.pdf)
- The registrar lists a 2024 undergraduate student-status rule and 2025 rules for course assessment and overseas exchange credit recognition. Earlier university credit-management and course-selection documents also surfaced. The indexed material did not establish the official 2020-cohort handling of retakes, substitutions, waivers or overlap for either school. [Student-status rule](https://jiaowu.buaa.edu.cn/info/1222/4386.htm) · [Assessment rule](https://jiaowu.buaa.edu.cn/info/1222/8289.htm) · [Exchange credit recognition](https://jiaowu.buaa.edu.cn/info/1222/8294.htm) · [2010 credit management](https://is.buaa.edu.cn/__local/A/86/68/99CABF11F2BF0E80AF5653CE1F4_0E5CC2EA_3E275.pdf?e=.pdf) · [2010 course selection](https://is.buaa.edu.cn/__local/A/4A/25/56CD3701654592AB6FAADE33E38_D260DD32_1FC51.pdf?e=.pdf)
- School 6 uses numerical and qualification facts from the pinned community reference. School 8 uses the existing catalog snapshot and its community source. This change adds no upstream implementation or course rows. [School 6 reference](https://github.com/TrickEye/can_I_Graduate/blob/5e0f0355455d7eb7e69f953a23ca405e5af7ebed/src/App.vue#L450-L461) · [School 8 reference](https://github.com/HoBeedzc/CreditCount)
