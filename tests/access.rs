//! Laws and behaviour of `auth::access` (feature `access`).

use auth::access::{
    Action, Assignment, Directory, Membership, Path, Place, Scope, Template, laws, may_manage_user,
};
use auth::session_cap::{Cap, Class};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AppAction {
    DocRead,
    DocExport,
    DocWrite,
    TeamManage,
    OrgBilling,
    OrgAudit,
}

impl Action for AppAction {
    const ALL: &'static [Self] = &[
        Self::DocRead,
        Self::DocExport,
        Self::DocWrite,
        Self::TeamManage,
        Self::OrgBilling,
        Self::OrgAudit,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::DocRead => "doc.read",
            Self::DocExport => "doc.export",
            Self::DocWrite => "doc.write",
            Self::TeamManage => "team.manage",
            Self::OrgBilling => "org.billing",
            Self::OrgAudit => "org.audit",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "doc.read" => Some(Self::DocRead),
            "doc.export" => Some(Self::DocExport),
            "doc.write" => Some(Self::DocWrite),
            "team.manage" => Some(Self::TeamManage),
            "org.billing" => Some(Self::OrgBilling),
            "org.audit" => Some(Self::OrgAudit),
            _ => None,
        }
    }

    fn has_place(self) -> bool {
        matches!(
            self,
            Self::DocRead | Self::DocExport | Self::DocWrite | Self::TeamManage
        )
    }

    fn class(self) -> Class {
        match self {
            Self::DocRead => Class::Read,
            Self::DocExport | Self::OrgAudit => Class::SensitiveRead,
            Self::DocWrite => Class::Write,
            Self::TeamManage | Self::OrgBilling => Class::Manage,
        }
    }
}

// --- The six laws, one named test each --------------------------------------------------------

#[test]
fn default_deny() {
    laws::default_deny::<AppAction>();
}

#[test]
fn unknown_name_grants_nothing() {
    laws::unknown_name_grants_nothing::<AppAction>();
}

#[test]
fn union_does_not_depend_on_order() {
    laws::union_does_not_depend_on_order::<AppAction>();
}

#[test]
fn more_roles_never_remove_a_right() {
    laws::more_roles_never_remove_a_right::<AppAction>();
}

#[test]
fn scope_inherits_down_never_up_or_sideways() {
    laws::scope_inherits_down_never_up_or_sideways::<AppAction>();
}

#[test]
fn delegation_never_exceeds_the_caller() {
    laws::delegation_never_exceeds_the_caller::<AppAction>();
}

#[test]
fn explain_is_non_empty_exactly_when_allowed() {
    laws::explain_is_non_empty_exactly_when_allowed::<AppAction>();
}

#[test]
fn cap_is_the_last_and() {
    laws::cap_is_the_last_and::<AppAction>();
}

#[test]
fn run_all_laws_passes() {
    laws::run_all::<AppAction>();
}

// --- Additional behaviour ----------------------------------------------------------------------

#[test]
fn admin_holds_everything_but_is_still_limited_by_session_cap() {
    let dept = Place::new("dept");
    let mut dir = Directory::<AppAction>::new();
    dir.add_place(dept.clone(), None);

    let rights = dir.rights(&Membership::admin(), 0);
    assert!(rights.is_admin());
    for action in AppAction::ALL {
        assert!(rights.permits(Cap::full(), *action, None));
        assert!(rights.permits(Cap::full(), *action, Some(&dept)));
    }

    let read_only = Cap::read_only();
    assert!(rights.permits(read_only, AppAction::DocRead, Some(&dept)));
    assert!(!rights.permits(read_only, AppAction::DocExport, Some(&dept)));
    assert!(!rights.permits(read_only, AppAction::DocWrite, Some(&dept)));
    assert!(!rights.permits(read_only, AppAction::OrgBilling, None));
}

#[test]
fn explain_names_the_role_group_and_scope() {
    let root = Place::new("root");
    let dept = Place::new("dept");
    let mut dir = Directory::<AppAction>::new();
    dir.add_place(root.clone(), None);
    dir.add_place(dept.clone(), Some(root.clone()));
    dir.define_role("editor", ["doc.read", "doc.write"]);
    dir.define_group("g-editors", [Assignment::at("editor", root.clone())]);

    let rights = dir.rights(
        &Membership {
            admin: false,
            assignments: vec![Assignment::at("editor", dept.clone())],
            groups: vec!["g-editors".to_owned()],
        },
        0,
    );
    assert_eq!(
        rights.explain(Cap::full(), AppAction::DocWrite, Some(&dept)),
        // Sorted: "dept" before "root".
        vec![
            Path::Role {
                role: "editor".to_owned(),
                scope: Scope::Place(dept.clone()),
                group: None,
            },
            Path::Role {
                role: "editor".to_owned(),
                scope: Scope::Place(root.clone()),
                group: Some("g-editors".to_owned()),
            },
        ]
    );
    assert_eq!(
        rights.explain(Cap::full(), AppAction::OrgBilling, None),
        Vec::<Path>::new()
    );

    let admin = dir.rights(&Membership::admin(), 0);
    assert_eq!(
        admin.explain(Cap::full(), AppAction::OrgBilling, None),
        vec![Path::Admin]
    );
}

#[test]
fn holders_lists_exactly_the_users_allowed_somewhere_administrators_included() {
    let root = Place::new("root");
    let dept = Place::new("dept");
    let mut dir = Directory::<AppAction>::new();
    dir.add_place(root.clone(), None);
    dir.add_place(dept.clone(), Some(root));
    dir.define_role("editor", ["doc.write"]);
    dir.define_role("biller", ["org.billing"]);
    dir.define_group("g-editors", [Assignment::at("editor", dept.clone())]);

    let admin = Membership::admin();
    let direct = Membership {
        admin: false,
        assignments: vec![Assignment::at("editor", dept)],
        groups: Vec::new(),
    };
    let via_group = Membership {
        admin: false,
        assignments: Vec::new(),
        groups: vec!["g-editors".to_owned()],
    };
    let biller = Membership {
        admin: false,
        assignments: vec![Assignment::org("biller")],
        groups: Vec::new(),
    };
    let nobody = Membership::empty();
    let members = [
        ("admin", &admin),
        ("direct", &direct),
        ("group", &via_group),
        ("biller", &biller),
        ("nobody", &nobody),
    ];

    assert_eq!(
        dir.holders(Cap::full(), AppAction::DocWrite, members, 0),
        vec!["admin", "direct", "group"]
    );
    assert_eq!(
        dir.holders(Cap::full(), AppAction::OrgBilling, members, 0),
        vec!["admin", "biller"]
    );
    assert_eq!(
        dir.holders(Cap::full(), AppAction::OrgAudit, [("nobody", &nobody)], 0),
        Vec::<&str>::new()
    );
}

#[test]
fn cycle_in_place_tree_terminates_and_denies() {
    let a = Place::new("a");
    let b = Place::new("b");
    let c = Place::new("c");

    let mut dir = Directory::<AppAction>::new();
    dir.add_place(a.clone(), Some(b.clone()));
    dir.add_place(b.clone(), Some(a.clone()));
    dir.add_place(c.clone(), None);
    dir.define_role("reader", ["doc.read"]);

    let rights = dir.rights(
        &Membership {
            admin: false,
            assignments: vec![Assignment::at("reader", c.clone())],
            groups: Vec::new(),
        },
        0,
    );

    assert!(rights.permits(Cap::full(), AppAction::DocRead, Some(&c)));
    assert!(!rights.permits(Cap::full(), AppAction::DocRead, Some(&a)));
    assert!(!rights.permits(Cap::full(), AppAction::DocRead, Some(&b)));
}

#[test]
fn delegation_checks_org_and_group_and_unknown_names() {
    let root = Place::new("root");
    let dept = Place::new("dept");
    let mut dir = Directory::<AppAction>::new();
    dir.add_place(root.clone(), None);
    dir.add_place(dept.clone(), Some(root.clone()));
    dir.define_role("dept-editor", ["doc.read", "doc.write"]);
    dir.define_role("org-biller", ["org.billing"]);
    dir.define_group("g-dept", [Assignment::at("dept-editor", dept.clone())]);
    dir.define_group("g-org", [Assignment::org("org-biller")]);

    let dept_manager = dir.rights(
        &Membership {
            admin: false,
            assignments: vec![Assignment::at("dept-editor", dept.clone())],
            groups: Vec::new(),
        },
        0,
    );
    assert!(dir.may_change_group(&dept_manager, Cap::full(), "g-dept"));
    assert!(!dir.may_change_group(&dept_manager, Cap::full(), "g-org"));
    assert!(!dir.may_change_group(&dept_manager, Cap::full(), "missing-group"));
    assert!(!dir.may_grant_role(&dept_manager, Cap::full(), "missing-role"));
    assert!(!dir.may_grant_assignment(
        &dept_manager,
        Cap::full(),
        &Assignment::org("missing-role")
    ));

    let admin = dir.rights(&Membership::admin(), 0);
    assert!(dir.may_grant_role(&admin, Cap::full(), "org-biller"));
    assert!(dir.may_change_group(&admin, Cap::full(), "g-org"));

    // Changing who may do what is `Class::Manage` work, also for a role that only reads.
    dir.define_role("reader", ["doc.read"]);
    dir.define_group("g-empty", []);
    let read_only = Cap::read_only();
    assert!(!dir.may_grant_role(&admin, read_only, "reader"));
    assert!(!dir.may_grant_assignment(&admin, read_only, &Assignment::org("reader")));
    assert!(!dir.may_change_group(&admin, read_only, "g-empty"));
    assert!(may_manage_user(
        &admin,
        Cap::full(),
        "alice",
        &dept_manager,
        "bob"
    ));
    assert!(!may_manage_user(
        &admin,
        Cap::full(),
        "alice",
        &admin,
        "alice"
    ));
}

#[test]
fn assignment_expires_exactly_at_until() {
    let dept = Place::new("dept");
    let mut dir = Directory::<AppAction>::new();
    dir.add_place(dept.clone(), None);
    dir.define_role("editor", ["doc.read", "doc.write"]);
    dir.define_group(
        "g-temp",
        [Assignment::at("editor", dept.clone()).until(200)],
    );

    let direct = Membership {
        admin: false,
        assignments: vec![Assignment::at("editor", dept.clone()).until(100)],
        groups: Vec::new(),
    };
    assert!(
        dir.rights(&direct, 99)
            .permits(Cap::full(), AppAction::DocWrite, Some(&dept))
    );
    assert!(
        !dir.rights(&direct, 100)
            .permits(Cap::full(), AppAction::DocWrite, Some(&dept))
    );
    assert!(
        !dir.rights(&direct, 101)
            .permits(Cap::full(), AppAction::DocWrite, Some(&dept))
    );

    let grouped = Membership {
        admin: false,
        assignments: Vec::new(),
        groups: vec!["g-temp".to_owned()],
    };
    assert!(
        dir.rights(&grouped, 199)
            .permits(Cap::full(), AppAction::DocRead, Some(&dept))
    );
    assert!(
        !dir.rights(&grouped, 200)
            .permits(Cap::full(), AppAction::DocRead, Some(&dept))
    );

    let forever = Membership {
        admin: false,
        assignments: vec![Assignment::at("editor", dept.clone())],
        groups: Vec::new(),
    };
    assert!(
        dir.rights(&forever, i64::MAX)
            .permits(Cap::full(), AppAction::DocRead, Some(&dept))
    );
    assert!(dir.rights(&Membership::admin(), i64::MAX).is_admin());
}

#[test]
fn a_copied_role_does_not_change_when_the_template_changes() {
    let mut template = Template::new("editor", ["doc.write"]);
    let mut dir = Directory::<AppAction>::new();
    dir.copy_template(&template, "tenant-editor");

    template.actions.push("org.billing".to_owned());
    template.actions.retain(|a| a != "doc.write");

    let member = Membership {
        admin: false,
        assignments: vec![Assignment::org("tenant-editor")],
        groups: Vec::new(),
    };
    let rights = dir.rights(&member, 0);
    assert!(rights.permits(Cap::full(), AppAction::DocWrite, None));
    assert!(!rights.permits(Cap::full(), AppAction::OrgBilling, None));
}

#[test]
fn a_copied_role_takes_a_new_template_version_only_when_copied_again() {
    let mut template = Template::new("editor", ["doc.read", "doc.write"]);
    let mut dir = Directory::<AppAction>::new();
    dir.copy_template(&template, "editor");
    let member = Membership {
        assignments: vec![Assignment::org("editor")],
        ..Membership::default()
    };
    let before = dir.rights(&member, 0);
    assert!(before.permits(Cap::full(), AppAction::DocWrite, None));

    template.actions = vec!["org.billing".to_owned()];
    template.name = "billing".to_owned();
    assert_eq!(dir.rights(&member, 0), before);
    assert!(
        !dir.rights(&member, 0)
            .permits(Cap::full(), AppAction::OrgBilling, None)
    );

    // Copying again is the explicit way to take the new version.
    dir.copy_template(&template, "editor");
    assert!(
        dir.rights(&member, 0)
            .permits(Cap::full(), AppAction::OrgBilling, None)
    );
    assert!(
        !dir.rights(&member, 0)
            .permits(Cap::full(), AppAction::DocWrite, None)
    );
}

#[test]
fn a_template_with_unknown_names_grants_nothing_for_them() {
    let template = Template::new("odd", ["doc.read", "no.such.action"]);
    let mut dir = Directory::<AppAction>::new();
    dir.copy_template(&template, "odd");
    let rights = dir.rights(
        &Membership {
            assignments: vec![Assignment::org("odd")],
            ..Membership::default()
        },
        0,
    );
    assert!(rights.permits(Cap::full(), AppAction::DocRead, None));
    assert!(!rights.permits(Cap::full(), AppAction::DocWrite, None));
}
