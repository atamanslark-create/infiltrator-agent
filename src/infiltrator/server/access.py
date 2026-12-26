class Access:
    def __init__(self, store, owners):
        self.store = store
        self.owners = set(owners)

    def admin(self, user):
        return self.store.one("SELECT * FROM admins WHERE id=? AND enabled=1", (user,))

    def super(self, user):
        admin = self.admin(user)
        return user in self.owners or bool(admin and admin["role"] == "super")

    def require_super(self, user):
        if not self.super(user):
            raise PermissionError("Только SuperAdmin")

    def allowed(self, user, agent, permission):
        if self.super(user):
            return True
        if not self.admin(user):
            return False
        return bool(
            self.store.one(
                "SELECT 1 FROM grants WHERE admin_id=? AND permission=? AND "
                "((scope='agent' AND target=?) OR (scope='group' AND target=?))",
                (user, permission, agent["id"], str(agent["group_id"])),
            )
        )

    def action_enabled(self, agent, action):
        if not action["enabled"] or not self.store.setting("execution_enabled", True):
            return False
        policies = self.store.rows(
            "SELECT allowed FROM policies WHERE action_id=? AND "
            "((scope='agent' AND target=?) OR (scope='group' AND target=?))",
            (action["id"], agent["id"], str(agent["group_id"])),
        )
        return bool(policies) and all(row["allowed"] for row in policies)

    def can_run(self, user, agent, action):
        return bool(
            agent["enabled"]
            and self.action_enabled(agent, action)
            and (
                self.super(user)
                or (self.allowed(user, agent, "view") and self.allowed(user, agent, "run:" + action["id"]))
            )
        )
