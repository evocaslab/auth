//! Generic pure access evaluator (feature `access`): roles, groups, subtree scope, and delegation
//! checks over the calling app's action catalogue.
//!
//! The app defines a closed enum of its actions and implements [`Action`] on it, loads the tenant's
//! [`Directory`] and the user's [`Membership`] from its own store, and evaluates [`Directory::rights`]
//! into [`Rights`]. Everything here is pure data with no storage, no locking, no clock, and no deny
//! rules: the union of grants never depends on order.
//!
//! Only actions with [`Action::has_place`] returning `true` can be granted at [`Scope::Place`];
//! organisation-wide actions require [`Scope::Org`] or [`Membership::admin`].
//!
//! The session [`Cap`] is the last AND of every check: each public answer (`permits`,
//! `permits_anywhere`, `explain`, `holders`, the delegation checks) takes a `Cap`, and the uncapped
//! grant test is private, so no path, an administrator's included, skips it.
//!
//! # Example
//!
//! ```
//! use auth::access::{Action, Assignment, Directory, Membership, Place, Scope};
//! use auth::session_cap::{Cap, Class};
//!
//! #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
//! enum AppAction {
//!     DocRead,
//!     DocWrite,
//!     OrgBilling,
//! }
//!
//! impl Action for AppAction {
//!     const ALL: &'static [Self] = &[Self::DocRead, Self::DocWrite, Self::OrgBilling];
//!
//!     fn name(self) -> &'static str {
//!         match self {
//!             Self::DocRead => "doc.read",
//!             Self::DocWrite => "doc.write",
//!             Self::OrgBilling => "org.billing",
//!         }
//!     }
//!
//!     fn parse(name: &str) -> Option<Self> {
//!         match name {
//!             "doc.read" => Some(Self::DocRead),
//!             "doc.write" => Some(Self::DocWrite),
//!             "org.billing" => Some(Self::OrgBilling),
//!             _ => None,
//!         }
//!     }
//!
//!     fn has_place(self) -> bool {
//!         matches!(self, Self::DocRead | Self::DocWrite)
//!     }
//!
//!     fn class(self) -> Class {
//!         match self {
//!             Self::DocRead => Class::Read,
//!             Self::DocWrite => Class::Write,
//!             Self::OrgBilling => Class::Manage,
//!         }
//!     }
//! }
//!
//! let root = Place::new("root");
//! let dept = Place::new("dept");
//! let mut dir = Directory::<AppAction>::new();
//! dir.add_place(root.clone(), None);
//! dir.add_place(dept.clone(), Some(root));
//! dir.define_role("editor", ["doc.read", "doc.write", "unknown.action"]);
//!
//! let membership = Membership {
//!     admin: false,
//!     assignments: vec![Assignment::at("editor", dept.clone())],
//!     groups: Vec::new(),
//! };
//! let rights = dir.rights(&membership, 0);
//! assert!(rights.permits(Cap::full(), AppAction::DocWrite, Some(&dept)));
//! assert!(!rights.permits(Cap::read_only(), AppAction::DocWrite, Some(&dept)));
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::session_cap::{Cap, Class};

/// An action in the calling app's catalogue.
///
/// The app defines a closed enum of every action it knows and implements this trait on it. Unknown
/// names stored in data never parse to an action and grant nothing.
pub trait Action: Copy + Eq + Ord + fmt::Debug + 'static {
    /// Every action in the catalogue, in a stable order.
    const ALL: &'static [Self];

    /// The stable text name stored in roles and logs (for example `"doc.read"`).
    fn name(self) -> &'static str;

    /// Parse a stored action name. Returns `None` for any unknown name.
    fn parse(name: &str) -> Option<Self>;

    /// Whether this action can be scoped to a [`Place`] (for example a department) rather than
    /// only the whole organisation.
    fn has_place(self) -> bool;

    /// The [`Class`] this action belongs to for [`Cap`].
    fn class(self) -> Class;
}

/// A place in the organisation's tree (for example a department, branch, or team).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place(String);

impl Place {
    /// Name a place by its stable identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The place identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where an [`Assignment`] applies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// The whole organisation.
    Org,
    /// One [`Place`] and its descendants in the [`Directory`] tree.
    Place(Place),
}

/// A role granted at a [`Scope`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Assignment {
    /// The role identifier in [`Directory`].
    pub role: String,
    /// Where the role's actions apply.
    pub scope: Scope,
    /// The first instant (Unix seconds) at which the assignment no longer grants anything, or
    /// `None` for no expiry. The grant covers `[start, until)`: at `now == until` it is gone.
    pub until: Option<i64>,
}

impl Assignment {
    /// Grant `role` across the whole organisation.
    #[must_use]
    pub fn org(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            scope: Scope::Org,
            until: None,
        }
    }

    /// Grant `role` at `place` and its descendants.
    #[must_use]
    pub fn at(role: impl Into<String>, place: Place) -> Self {
        Self {
            role: role.into(),
            scope: Scope::Place(place),
            until: None,
        }
    }

    /// Make the grant temporary: it stops granting at `until` (Unix seconds, exclusive).
    #[must_use]
    pub fn until(mut self, until: i64) -> Self {
        self.until = Some(until);
        self
    }

    /// Whether the assignment still grants at `now` (Unix seconds).
    #[must_use]
    pub fn is_active(&self, now: i64) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

/// What a user holds in a tenant: admin flag, direct [`Assignment`]s, and group identifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    /// Whether the user is an organisation administrator (holds every action everywhere, subject
    /// only to any [`Cap`] applied afterwards).
    pub admin: bool,
    /// Roles granted directly to the user.
    pub assignments: Vec<Assignment>,
    /// Group identifiers whose [`Assignment`]s the user inherits.
    pub groups: Vec<String>,
}

impl Membership {
    /// A membership with no rights at all.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// An administrator membership.
    #[must_use]
    pub fn admin() -> Self {
        Self {
            admin: true,
            assignments: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// One way a right is held, as returned by [`Rights::explain`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Path {
    /// The user is an organisation administrator.
    Admin,
    /// A role granted at a scope, directly or through a group.
    Role {
        /// The role identifier.
        role: String,
        /// Where the role was granted.
        scope: Scope,
        /// The group the assignment came through, or `None` for a direct assignment.
        group: Option<String>,
    },
}

/// A named set of action names an app ships as a starting point for a tenant's roles.
///
/// A template is data, not a role: [`Directory::copy_template`] copies its actions into the
/// directory under a role name, and the copy never follows later edits of the template. Unknown
/// names are kept as text and grant nothing once copied, like any stored role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    /// The template's own name (for example `"editor"`); a copied role may use another name.
    pub name: String,
    /// Stored action names, as in [`Directory::define_role`].
    pub actions: Vec<String>,
}

impl Template {
    /// A template from a name and stored action names.
    #[must_use]
    pub fn new<I, S>(name: impl Into<String>, actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            actions: actions.into_iter().map(Into::into).collect(),
        }
    }
}

/// A tenant's place tree, roles, and groups, generic over the app's [`Action`] catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory<A: Action> {
    places: BTreeMap<Place, Option<Place>>,
    roles: BTreeMap<String, BTreeSet<A>>,
    groups: BTreeMap<String, Vec<Assignment>>,
}

impl<A: Action> Default for Directory<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Action> Directory<A> {
    /// An empty directory with no places, roles, or groups.
    #[must_use]
    pub fn new() -> Self {
        Self {
            places: BTreeMap::new(),
            roles: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }

    /// Register a [`Place`] with its optional parent in the tree.
    pub fn add_place(&mut self, place: Place, parent: Option<Place>) {
        self.places.insert(place, parent);
    }

    /// Define or replace a role from stored action names. Unknown names are ignored and grant
    /// nothing.
    ///
    /// Checks nothing about the caller. The delegation checks are necessary, not sufficient: first
    /// check the caller's own manage action.
    pub fn define_role<I, S>(&mut self, role: impl Into<String>, action_names: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parsed = action_names
            .into_iter()
            .filter_map(|name| A::parse(name.as_ref()))
            .collect();
        self.roles.insert(role.into(), parsed);
    }

    /// Copy a [`Template`] into this directory as the role `role`. The role holds the template's
    /// actions as of now; changing the template afterwards does not change the role.
    ///
    /// Checks nothing about the caller. The delegation checks are necessary, not sufficient: first
    /// check the caller's own manage action.
    pub fn copy_template(&mut self, template: &Template, role: impl Into<String>) {
        self.define_role(role, &template.actions);
    }

    /// Define or replace a group from its [`Assignment`]s.
    pub fn define_group<I>(&mut self, group: impl Into<String>, assignments: I)
    where
        I: IntoIterator<Item = Assignment>,
    {
        self.groups
            .insert(group.into(), assignments.into_iter().collect());
    }

    /// Evaluate a user's [`Membership`] into [`Rights`] as of `now` (Unix seconds). An
    /// [`Assignment`] whose `until` is at or before `now` grants nothing; the crate reads no clock.
    #[must_use]
    pub fn rights(&self, membership: &Membership, now: i64) -> Rights<A> {
        if membership.admin {
            return Rights {
                admin: true,
                org_actions: BTreeSet::new(),
                place_actions: BTreeMap::new(),
                places: self.places.clone(),
                grants: Vec::new(),
            };
        }

        let mut org_actions = BTreeSet::new();
        let mut place_actions: BTreeMap<Place, BTreeSet<A>> = BTreeMap::new();

        let mut grants = Vec::new();

        let direct = membership
            .assignments
            .iter()
            .map(|assignment| (None, assignment));
        let through_groups = membership.groups.iter().flat_map(|group| {
            self.groups
                .get(group)
                .into_iter()
                .flatten()
                .map(move |assignment| (Some(group), assignment))
        });

        for (group, assignment) in direct
            .chain(through_groups)
            .filter(|(_, assignment)| assignment.is_active(now))
        {
            let Some(actions) = self.roles.get(&assignment.role) else {
                continue;
            };
            let granted: BTreeSet<A> = match &assignment.scope {
                Scope::Org => actions.clone(),
                Scope::Place(_) => actions
                    .iter()
                    .copied()
                    .filter(|action| action.has_place())
                    .collect(),
            };
            if !granted.is_empty() {
                grants.push((
                    Path::Role {
                        role: assignment.role.clone(),
                        scope: assignment.scope.clone(),
                        group: group.cloned(),
                    },
                    granted,
                ));
            }
            match &assignment.scope {
                Scope::Org => {
                    org_actions.extend(actions.iter().copied());
                }
                Scope::Place(place) => {
                    let scoped: Vec<A> = actions
                        .iter()
                        .copied()
                        .filter(|action| action.has_place())
                        .collect();
                    if !scoped.is_empty() {
                        place_actions
                            .entry(place.clone())
                            .or_default()
                            .extend(scoped);
                    }
                }
            }
        }

        Rights {
            admin: false,
            org_actions,
            place_actions,
            places: self.places.clone(),
            grants,
        }
    }

    /// The users in `members` who may perform `action` at some place or organisation-wide under
    /// `cap`, administrators included, in the order given. Pass [`Cap::full`] to list who holds
    /// the right whatever session they use. The directory holds no users: the app passes each
    /// user's identifier with the [`Membership`] it loaded; `now` is Unix seconds, as in
    /// [`Directory::rights`].
    #[must_use]
    pub fn holders<'a, U, I>(&self, cap: Cap, action: A, members: I, now: i64) -> Vec<U>
    where
        I: IntoIterator<Item = (U, &'a Membership)>,
    {
        members
            .into_iter()
            .filter(|(_, membership)| self.rights(membership, now).permits_anywhere(cap, action))
            .map(|(user, _)| user)
            .collect()
    }

    /// Whether `caller`, in a session limited by `cap`, holds every action in `role` across the
    /// whole organisation and may grant it at [`Scope::Org`]. Returns `false` if `role` is unknown,
    /// or if `cap` refuses [`Class::Manage`]: changing who may do what is that class of work.
    ///
    /// Necessary, not sufficient: first check the caller's own manage action.
    #[must_use]
    pub fn may_grant_role(&self, caller: &Rights<A>, cap: Cap, role: &str) -> bool {
        let Some(actions) = self.roles.get(role) else {
            return false;
        };
        cap.allows(Class::Manage)
            && actions
                .iter()
                .all(|action| caller.permits(cap, *action, None))
    }

    /// Whether `caller`, in a session limited by `cap`, holds every action that `assignment`
    /// grants in its [`Scope`]. Returns `false` if the assignment's role is unknown, or if `cap`
    /// refuses [`Class::Manage`].
    ///
    /// Necessary, not sufficient: first check the caller's own manage action.
    #[must_use]
    pub fn may_grant_assignment(
        &self,
        caller: &Rights<A>,
        cap: Cap,
        assignment: &Assignment,
    ) -> bool {
        let Some(actions) = self.roles.get(&assignment.role) else {
            return false;
        };
        if !cap.allows(Class::Manage) {
            return false;
        }
        match &assignment.scope {
            Scope::Org => actions
                .iter()
                .all(|action| caller.permits(cap, *action, None)),
            Scope::Place(place) => actions.iter().all(|action| {
                if action.has_place() {
                    caller.permits(cap, *action, Some(place))
                } else {
                    caller.permits(cap, *action, None)
                }
            }),
        }
    }

    /// Whether `caller`, in a session limited by `cap`, holds every assignment in `group`.
    /// Returns `false` if `group` is unknown, or if `cap` refuses [`Class::Manage`].
    ///
    /// Necessary, not sufficient: first check the caller's own manage action.
    #[must_use]
    pub fn may_change_group(&self, caller: &Rights<A>, cap: Cap, group: &str) -> bool {
        let Some(assignments) = self.groups.get(group) else {
            return false;
        };
        cap.allows(Class::Manage)
            && assignments
                .iter()
                .all(|assignment| self.may_grant_assignment(caller, cap, assignment))
    }
}

/// The resolved rights of one user in a [`Directory`].
///
/// Pure data: owns its grants and place tree snapshot so it can be stored on a request without
/// lifetimes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rights<A: Action> {
    admin: bool,
    org_actions: BTreeSet<A>,
    place_actions: BTreeMap<Place, BTreeSet<A>>,
    places: BTreeMap<Place, Option<Place>>,
    grants: Vec<(Path, BTreeSet<A>)>,
}

impl<A: Action> Rights<A> {
    /// Whether the user is an organisation administrator.
    #[must_use]
    pub const fn is_admin(&self) -> bool {
        self.admin
    }

    /// What the user's grants allow, before any session [`Cap`]. Private on purpose: every
    /// public answer goes through the cap, the last AND of every access check.
    fn allows(&self, action: A, place: Option<&Place>) -> bool {
        if self.admin || self.org_actions.contains(&action) {
            return true;
        }
        if !action.has_place() {
            return false;
        }
        let Some(target) = place else {
            return false;
        };

        self.chain(target).iter().any(|cur| {
            self.place_actions
                .get(*cur)
                .is_some_and(|actions| actions.contains(&action))
        })
    }

    /// `target` and its ancestors, nearest first; stops at a missing parent or after a cycle.
    fn chain<'a>(&'a self, target: &'a Place) -> Vec<&'a Place> {
        let mut chain = vec![target];
        let mut cur = target;
        for _ in 0..=self.places.len() {
            match self.places.get(cur) {
                Some(Some(parent)) => {
                    cur = parent;
                    chain.push(cur);
                }
                _ => break,
            }
        }
        chain
    }

    /// Whether the user's grants allow `action` organisation-wide or at some place, before any
    /// session [`Cap`].
    fn allows_anywhere(&self, action: A) -> bool {
        self.admin
            || self.org_actions.contains(&action)
            || (action.has_place()
                && self
                    .place_actions
                    .values()
                    .any(|actions| actions.contains(&action)))
    }

    /// Whether the user may perform `action` organisation-wide or at some place under a session
    /// [`Cap`]. Administrators are limited by `cap` like everyone else.
    #[must_use]
    pub fn permits_anywhere(&self, cap: Cap, action: A) -> bool {
        cap.permits(self.allows_anywhere(action), action.class())
    }

    /// Every [`Path`] by which the user may perform `action` at `place` (`None` for an
    /// organisation-wide check) under a session [`Cap`], sorted. Empty exactly when
    /// [`Rights::permits`] is `false`: a cap that refuses the action's class leaves no path.
    #[must_use]
    pub fn explain(&self, cap: Cap, action: A, place: Option<&Place>) -> Vec<Path> {
        if !cap.allows(action.class()) {
            return Vec::new();
        }
        if self.admin {
            return vec![Path::Admin];
        }
        let chain = place.map(|target| self.chain(target));
        let mut paths: Vec<Path> = self
            .grants
            .iter()
            .filter(|(path, actions)| {
                actions.contains(&action)
                    && match path {
                        Path::Role {
                            scope: Scope::Place(at),
                            ..
                        } => chain.as_ref().is_some_and(|c| c.contains(&at)),
                        Path::Role {
                            scope: Scope::Org, ..
                        }
                        | Path::Admin => true,
                    }
            })
            .map(|(path, _)| path.clone())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Whether the user may perform `action` at `place` (`None` for an organisation-wide check)
    /// under a session [`Cap`]. The cap is the last AND of every grant path; administrators are
    /// limited by it like everyone else. This and the other public checks are the only answers:
    /// the uncapped grant test is private.
    #[must_use]
    pub fn permits(&self, cap: Cap, action: A, place: Option<&Place>) -> bool {
        cap.permits(self.allows(action, place), action.class())
    }
}

/// Whether `caller`, in a session limited by `cap`, may manage `target`'s account (never oneself,
/// never an admin unless `caller` is an admin, and never a user who holds any right `caller`
/// does not hold). Managing an account is [`Class::Manage`] work: a cap that refuses that class
/// refuses it, an administrator's session included.
///
/// Necessary, not sufficient: first check the caller's own manage action.
#[must_use]
pub fn may_manage_user<A: Action>(
    caller: &Rights<A>,
    cap: Cap,
    caller_id: &str,
    target: &Rights<A>,
    target_id: &str,
) -> bool {
    if caller_id == target_id || !cap.allows(Class::Manage) {
        return false;
    }
    if target.is_admin() {
        return caller.is_admin();
    }
    if caller.is_admin() {
        return true;
    }
    let org_ok = target
        .org_actions
        .iter()
        .all(|action| caller.permits(cap, *action, None));
    let place_ok = target.place_actions.iter().all(|(place, actions)| {
        actions
            .iter()
            .all(|action| caller.permits(cap, *action, Some(place)))
    });
    org_ok && place_ok
}

/// Law test kit for an app to run against its own [`Action`] catalogue.
pub mod laws {
    use super::{Action, Assignment, Directory, Membership, Place, Rights, may_manage_user};
    use crate::session_cap::{Cap, Class};

    fn fixture_tree<A: Action>() -> (Directory<A>, Place, Place, Place, Place) {
        let root = Place::new("law-root");
        let dept_a = Place::new("law-dept-a");
        let team_a = Place::new("law-team-a");
        let dept_b = Place::new("law-dept-b");

        let mut dir = Directory::new();
        dir.add_place(root.clone(), None);
        dir.add_place(dept_a.clone(), Some(root.clone()));
        dir.add_place(team_a.clone(), Some(dept_a.clone()));
        dir.add_place(dept_b.clone(), Some(root.clone()));
        (dir, root, dept_a, team_a, dept_b)
    }

    /// Run every law in this module against `A`.
    ///
    /// # Panics
    ///
    /// Panics if `A`'s [`Action`] implementation breaks any law.
    pub fn run_all<A: Action>() {
        default_deny::<A>();
        unknown_name_grants_nothing::<A>();
        union_does_not_depend_on_order::<A>();
        more_roles_never_remove_a_right::<A>();
        scope_inherits_down_never_up_or_sideways::<A>();
        expiry_never_adds_a_right_as_time_moves::<A>();
        delegation_never_exceeds_the_caller::<A>();
        explain_is_non_empty_exactly_when_allowed::<A>();
        cap_is_the_last_and::<A>();
    }

    /// Law: [`super::Rights::explain`] is non-empty exactly when [`super::Rights::permits`] is
    /// `true` (under [`Cap::full`]), for an administrator, direct, group, org and place grants
    /// alike.
    ///
    /// # Panics
    ///
    /// Panics if `explain` and the grants disagree for any action and place.
    pub fn explain_is_non_empty_exactly_when_allowed<A: Action>() {
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        let mid = A::ALL.len() / 2;
        let (first, second) = A::ALL.split_at(mid);
        dir.define_role("r1", first.iter().map(|a| a.name()));
        dir.define_role("r2", second.iter().map(|a| a.name()));
        dir.define_group("g1", [Assignment::at("r2", dept_b.clone())]);

        let memberships = [
            Membership::empty(),
            Membership::admin(),
            Membership {
                admin: false,
                assignments: vec![Assignment::at("r1", dept_a.clone())],
                groups: vec!["g1".to_owned()],
            },
            Membership {
                admin: false,
                assignments: vec![Assignment::org("r2"), Assignment::at("r1", root.clone())],
                groups: Vec::new(),
            },
        ];
        for membership in &memberships {
            let rights = dir.rights(membership, 0);
            for action in A::ALL {
                for place in [
                    None,
                    Some(&root),
                    Some(&dept_a),
                    Some(&team_a),
                    Some(&dept_b),
                ] {
                    assert_eq!(
                        !rights.explain(Cap::full(), *action, place).is_empty(),
                        rights.allows(*action, place),
                        "explain and allows disagree for {:?} at {place:?}",
                        action.name()
                    );
                }
            }
        }
    }

    /// Law: the session [`Cap`] is the last AND of every check. For every cap and for direct,
    /// group, org, scoped and administrator grants, nothing the cap refuses is allowed by
    /// `permits`, `permits_anywhere`, `explain`, `holders` or the delegation checks, and what the
    /// cap allows is exactly what the grants allow.
    ///
    /// # Panics
    ///
    /// Panics if any public check allows an action whose class the cap refuses, or refuses one
    /// that both the grants and the cap allow.
    pub fn cap_is_the_last_and<A: Action>() {
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        let mid = A::ALL.len() / 2;
        let (first, second) = A::ALL.split_at(mid);
        dir.define_role("r1", first.iter().map(|a| a.name()));
        dir.define_role("r2", second.iter().map(|a| a.name()));
        dir.define_role("all", A::ALL.iter().map(|a| a.name()));
        dir.define_group("g1", [Assignment::at("r2", dept_b.clone())]);

        let memberships = [
            Membership::empty(),
            Membership::admin(),
            Membership {
                admin: false,
                assignments: vec![Assignment::at("r1", dept_a.clone())],
                groups: Vec::new(),
            },
            Membership {
                admin: false,
                assignments: Vec::new(),
                groups: vec!["g1".to_owned()],
            },
            Membership {
                admin: false,
                assignments: vec![Assignment::org("all")],
                groups: Vec::new(),
            },
        ];
        let places = [
            None,
            Some(&root),
            Some(&dept_a),
            Some(&team_a),
            Some(&dept_b),
        ];
        for mask in 0_u8..(1 << Class::ALL.len()) {
            let cap = Cap::of(
                Class::ALL
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| mask & (1 << index) != 0)
                    .map(|(_, class)| *class),
            );
            for membership in &memberships {
                let rights = dir.rights(membership, 0);
                for action in A::ALL {
                    let class_ok = cap.allows(action.class());
                    for place in places {
                        let capped = rights.permits(cap, *action, place);
                        assert_eq!(
                            capped,
                            rights.allows(*action, place) && class_ok,
                            "permits is not grants AND cap for {:?} at {place:?}",
                            action.name()
                        );
                        assert_eq!(
                            !rights.explain(cap, *action, place).is_empty(),
                            capped,
                            "explain ignores the cap for {:?} at {place:?}",
                            action.name()
                        );
                    }
                    let anywhere = rights.permits_anywhere(cap, *action);
                    assert_eq!(anywhere, rights.allows_anywhere(*action) && class_ok);
                    assert_eq!(
                        dir.holders(cap, *action, [(0_u8, membership)], 0),
                        if anywhere { vec![0_u8] } else { Vec::new() },
                        "holders ignores the cap for {:?}",
                        action.name()
                    );
                }
                if !cap.allows(Class::Manage) {
                    let target = dir.rights(&Membership::empty(), 0);
                    assert!(!may_manage_user(&rights, cap, "a", &target, "b"));
                    assert!(
                        !dir.may_grant_role(&rights, cap, "all"),
                        "may_grant_role passes a cap without Manage"
                    );
                }
                for action in A::ALL {
                    if !cap.allows(action.class()) {
                        assert!(
                            !dir.may_grant_role(&rights, cap, "all"),
                            "may_grant_role ignores the cap for {:?}",
                            action.name()
                        );
                        assert!(
                            !dir.may_grant_assignment(&rights, cap, &Assignment::org("all")),
                            "may_grant_assignment ignores the cap for {:?}",
                            action.name()
                        );
                    }
                }
            }
        }
    }

    /// Law: an empty membership grants no action anywhere.
    ///
    /// # Panics
    ///
    /// Panics if any action in `A::ALL` is allowed for [`Membership::empty`].
    pub fn default_deny<A: Action>() {
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir.define_role("all", A::ALL.iter().map(|a| a.name()));
        dir.define_group("g-all", [Assignment::org("all")]);

        let rights = dir.rights(&Membership::empty(), 0);
        assert!(!rights.is_admin(), "empty membership must not be admin");
        for action in A::ALL {
            for place in [
                None,
                Some(&root),
                Some(&dept_a),
                Some(&team_a),
                Some(&dept_b),
            ] {
                assert!(
                    !rights.allows(*action, place),
                    "default deny broken for {:?} at {place:?}",
                    action.name()
                );
            }
        }
    }

    /// Law: unknown action, role, and group names grant nothing, and every known action name
    /// round-trips through [`Action::parse`].
    ///
    /// # Panics
    ///
    /// Panics if an unknown name grants an action or a known name fails to round-trip.
    pub fn unknown_name_grants_nothing<A: Action>() {
        for action in A::ALL {
            assert_eq!(
                A::parse(action.name()),
                Some(*action),
                "Action::parse must round-trip {:?}",
                action.name()
            );
        }
        assert!(A::parse("").is_none(), "empty name must not parse");
        assert!(
            A::parse("__auth_unknown_action__").is_none(),
            "unknown name must not parse"
        );

        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir.define_role(
            "unknown-only",
            ["", "__auth_unknown_action__", "no.such.action"],
        );
        dir.define_group(
            "g-unknown",
            [
                Assignment::org("unknown-only"),
                Assignment::org("no-such-role"),
            ],
        );

        let membership = Membership {
            admin: false,
            assignments: vec![
                Assignment::org("unknown-only"),
                Assignment::at("unknown-only", dept_a.clone()),
                Assignment::org("no-such-role"),
            ],
            groups: vec!["g-unknown".to_owned(), "no-such-group".to_owned()],
        };
        let rights = dir.rights(&membership, 0);
        for action in A::ALL {
            for place in [
                None,
                Some(&root),
                Some(&dept_a),
                Some(&team_a),
                Some(&dept_b),
            ] {
                assert!(
                    !rights.allows(*action, place),
                    "unknown name granted {:?} at {place:?}",
                    action.name()
                );
            }
        }
    }

    /// Law: the union of roles and groups does not depend on assignment, group, or action order.
    ///
    /// # Panics
    ///
    /// Panics if reordering roles, assignments, or groups changes any decision.
    pub fn union_does_not_depend_on_order<A: Action>() {
        let mid = A::ALL.len() / 2;
        let (first, second) = A::ALL.split_at(mid);

        let (mut dir_fwd, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir_fwd.define_role("r1", first.iter().map(|a| a.name()));
        dir_fwd.define_role("r2", second.iter().map(|a| a.name()));
        dir_fwd.define_group(
            "g1",
            [
                Assignment::at("r1", dept_a.clone()),
                Assignment::at("r2", dept_b.clone()),
            ],
        );
        dir_fwd.define_group("g2", [Assignment::org("r2")]);

        let (mut dir_rev, _, _, _, _) = fixture_tree::<A>();
        dir_rev.define_role("r1", first.iter().rev().map(|a| a.name()));
        dir_rev.define_role("r2", second.iter().rev().map(|a| a.name()));
        dir_rev.define_group(
            "g1",
            [
                Assignment::at("r2", dept_b.clone()),
                Assignment::at("r1", dept_a.clone()),
            ],
        );
        dir_rev.define_group("g2", [Assignment::org("r2")]);

        let m_fwd = Membership {
            admin: false,
            assignments: vec![Assignment::at("r1", dept_a.clone()), Assignment::org("r2")],
            groups: vec!["g1".to_owned(), "g2".to_owned()],
        };
        let m_rev = Membership {
            admin: false,
            assignments: vec![Assignment::org("r2"), Assignment::at("r1", dept_a.clone())],
            groups: vec!["g2".to_owned(), "g1".to_owned()],
        };

        let rights_fwd = dir_fwd.rights(&m_fwd, 0);
        let rights_rev = dir_rev.rights(&m_rev, 0);

        for action in A::ALL {
            for place in [
                None,
                Some(&root),
                Some(&dept_a),
                Some(&team_a),
                Some(&dept_b),
            ] {
                assert_eq!(
                    rights_fwd.allows(*action, place),
                    rights_rev.allows(*action, place),
                    "order changed decision for {:?} at {place:?}",
                    action.name()
                );
            }
        }
    }

    /// Law: adding roles or groups never removes an already granted right.
    ///
    /// # Panics
    ///
    /// Panics if a membership with extra assignments or groups loses a right.
    pub fn more_roles_never_remove_a_right<A: Action>() {
        let mid = A::ALL.len().div_ceil(2);
        let (first, second) = A::ALL.split_at(mid);

        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir.define_role("r1", first.iter().map(|a| a.name()));
        dir.define_role("r2", second.iter().map(|a| a.name()));
        dir.define_group("g2", [Assignment::org("r2")]);

        let base = Membership {
            admin: false,
            assignments: vec![Assignment::at("r1", dept_a.clone())],
            groups: Vec::new(),
        };
        let expanded = Membership {
            admin: false,
            assignments: vec![
                Assignment::at("r1", dept_a.clone()),
                Assignment::at("r2", dept_b.clone()),
            ],
            groups: vec!["g2".to_owned()],
        };

        let r_base = dir.rights(&base, 0);
        let r_expanded = dir.rights(&expanded, 0);

        for action in A::ALL {
            for place in [
                None,
                Some(&root),
                Some(&dept_a),
                Some(&team_a),
                Some(&dept_b),
            ] {
                if r_base.allows(*action, place) {
                    assert!(
                        r_expanded.allows(*action, place),
                        "adding roles removed {:?} at {place:?}",
                        action.name()
                    );
                }
            }
        }
    }

    /// Law: an assignment with `until` grants through `until - 1` and nothing from `until` on,
    /// and moving `now` forward never adds a right (rights only shrink as time passes).
    ///
    /// # Panics
    ///
    /// Panics if a right is held at `until`, is missing before it, or appears as `now` grows.
    pub fn expiry_never_adds_a_right_as_time_moves<A: Action>() {
        const UNTIL: i64 = 1_000;
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir.define_role("all", A::ALL.iter().map(|a| a.name()));
        dir.define_group(
            "g-temp",
            [Assignment::at("all", dept_b.clone()).until(UNTIL)],
        );

        let membership = Membership {
            admin: false,
            assignments: vec![
                Assignment::at("all", dept_a.clone()).until(UNTIL),
                Assignment::org("all").until(UNTIL / 2),
            ],
            groups: vec!["g-temp".to_owned()],
        };
        let places = [
            None,
            Some(&root),
            Some(&dept_a),
            Some(&team_a),
            Some(&dept_b),
        ];

        let held_just_before = dir.rights(&membership, UNTIL - 1);
        let held_at_until = dir.rights(&membership, UNTIL);
        for action in A::ALL {
            for place in places {
                assert!(
                    !held_at_until.allows(*action, place),
                    "{:?} still held at `until` at {place:?}",
                    action.name()
                );
            }
        }
        assert!(
            A::ALL
                .iter()
                .any(|action| places.iter().any(|p| held_just_before.allows(*action, *p))),
            "an assignment with `until` granted nothing before `until`"
        );

        let times = [
            i64::MIN,
            0,
            UNTIL / 2 - 1,
            UNTIL / 2,
            UNTIL - 1,
            UNTIL,
            i64::MAX,
        ];
        for pair in times.windows(2) {
            let earlier = dir.rights(&membership, pair[0]);
            let later = dir.rights(&membership, pair[1]);
            for action in A::ALL {
                for place in places {
                    if later.allows(*action, place) {
                        assert!(
                            earlier.allows(*action, place),
                            "{:?} appeared at {place:?} as now moved from {} to {}",
                            action.name(),
                            pair[0],
                            pair[1]
                        );
                    }
                }
            }
        }
    }

    /// Law: a place-scoped assignment inherits down the place tree and never up or sideways, and
    /// never grants actions where [`Action::has_place`] is `false`.
    ///
    /// # Panics
    ///
    /// Panics if scope inheritance leaks upward, sideways, or to an org-only action.
    pub fn scope_inherits_down_never_up_or_sideways<A: Action>() {
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        dir.define_role("all", A::ALL.iter().map(|a| a.name()));

        let membership = Membership {
            admin: false,
            assignments: vec![Assignment::at("all", dept_a.clone())],
            groups: Vec::new(),
        };
        let rights = dir.rights(&membership, 0);

        for action in A::ALL {
            if action.has_place() {
                assert!(
                    rights.allows(*action, Some(&dept_a)),
                    "{:?} must be allowed at its own place",
                    action.name()
                );
                assert!(
                    rights.allows(*action, Some(&team_a)),
                    "{:?} must inherit down to child place",
                    action.name()
                );
                assert!(
                    !rights.allows(*action, Some(&root)),
                    "{:?} must never inherit up",
                    action.name()
                );
                assert!(
                    !rights.allows(*action, Some(&dept_b)),
                    "{:?} must never inherit sideways",
                    action.name()
                );
                assert!(
                    !rights.allows(*action, None),
                    "{:?} at a place must not grant org-wide",
                    action.name()
                );
            } else {
                for place in [
                    None,
                    Some(&root),
                    Some(&dept_a),
                    Some(&team_a),
                    Some(&dept_b),
                ] {
                    assert!(
                        !rights.allows(*action, place),
                        "org-only action {:?} must not be granted in a place",
                        action.name()
                    );
                }
            }
        }
    }

    /// Law: delegation never grants a role, assignment, group, or user-management capability that
    /// exceeds what the caller holds, and never allows managing oneself.
    ///
    /// # Panics
    ///
    /// Panics if a caller can delegate rights they do not hold or manage themselves.
    pub fn delegation_never_exceeds_the_caller<A: Action>() {
        let (mut dir, root, dept_a, team_a, dept_b) = fixture_tree::<A>();
        let placed: Vec<&str> = A::ALL
            .iter()
            .filter(|a| a.has_place())
            .map(|a| a.name())
            .collect();
        dir.define_role("all", A::ALL.iter().map(|a| a.name()));
        dir.define_role("placed", placed.iter().copied());
        dir.define_group("g-root", [Assignment::at("placed", root.clone())]);

        let caller_m = Membership {
            admin: false,
            assignments: vec![Assignment::at("placed", dept_a.clone())],
            groups: Vec::new(),
        };
        let caller = dir.rights(&caller_m, 0);

        // Cannot grant into parent, sibling, or org scope.
        if !placed.is_empty() {
            assert!(dir.may_grant_assignment(
                &caller,
                Cap::full(),
                &Assignment::at("placed", dept_a.clone())
            ));
            assert!(dir.may_grant_assignment(
                &caller,
                Cap::full(),
                &Assignment::at("placed", team_a.clone())
            ));
            assert!(!dir.may_grant_assignment(
                &caller,
                Cap::full(),
                &Assignment::at("placed", root.clone())
            ));
            assert!(!dir.may_grant_assignment(
                &caller,
                Cap::full(),
                &Assignment::at("placed", dept_b.clone())
            ));
            assert!(!dir.may_grant_assignment(&caller, Cap::full(), &Assignment::org("placed")));
            assert!(!dir.may_change_group(&caller, Cap::full(), "g-root"));
        }

        // If any action is org-only or outside caller's subset, caller cannot grant `"all"` at org.
        if !A::ALL.is_empty() {
            assert!(!dir.may_grant_role(&caller, Cap::full(), "all"));
        }

        // If there are at least two placed actions, holding one does not allow granting the other.
        if placed.len() >= 2 {
            dir.define_role("first-only", [placed[0]]);
            dir.define_role("second-only", [placed[1]]);
            let narrow_caller = dir.rights(
                &Membership {
                    admin: false,
                    assignments: vec![Assignment::at("first-only", dept_a.clone())],
                    groups: Vec::new(),
                },
                0,
            );
            assert!(!dir.may_grant_assignment(
                &narrow_caller,
                Cap::full(),
                &Assignment::at("second-only", dept_a.clone())
            ));
        }

        manage_user_checks(&dir, &caller, team_a);
    }

    /// The `may_manage_user` half of [`delegation_never_exceeds_the_caller`].
    fn manage_user_checks<A: Action>(dir: &Directory<A>, caller: &Rights<A>, team_a: Place) {
        let full = Cap::full();
        // Never manage oneself; never manage a user with wider rights or an admin.
        assert!(!may_manage_user(caller, full, "alice", caller, "alice"));

        let wider_target = dir.rights(
            &Membership {
                admin: false,
                assignments: vec![Assignment::org("all")],
                groups: Vec::new(),
            },
            0,
        );
        if !A::ALL.is_empty() {
            assert!(!may_manage_user(
                caller,
                full,
                "alice",
                &wider_target,
                "bob"
            ));
        }
        let admin_target = dir.rights(&Membership::admin(), 0);
        assert!(!may_manage_user(
            caller,
            full,
            "alice",
            &admin_target,
            "carol"
        ));

        // Can manage a user whose rights are a subset inside caller's scope.
        let sub_target = dir.rights(
            &Membership {
                admin: false,
                assignments: vec![Assignment::at("placed", team_a)],
                groups: Vec::new(),
            },
            0,
        );
        assert!(may_manage_user(caller, full, "alice", &sub_target, "dave"));
    }
}
