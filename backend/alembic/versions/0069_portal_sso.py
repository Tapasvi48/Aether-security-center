"""Sign-in through the Aether Portal: the portal user an account is linked to, and the portal
tickets already used (one use each).

app_user.portal_sub holds the portal's user id ("sub" in the ticket) once an account has signed
in through the portal; NULL for every existing account. auth_source gains the value "portal"
(a plain string column, no constraint to change).

Revision ID: 0069_portal_sso
Revises: 0068_adv_exploited
"""

import sqlalchemy as sa
from alembic import op

revision = "0069_portal_sso"
down_revision = "0068_adv_exploited"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("app_user", sa.Column("portal_sub", sa.String(64), nullable=True))
    op.create_unique_constraint("uq_app_user_portal_sub", "app_user", ["portal_sub"])
    op.create_table(
        "portal_ticket_use",
        sa.Column("jti", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_portal_ticket_use_expires_at", "portal_ticket_use", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_portal_ticket_use_expires_at", table_name="portal_ticket_use")
    op.drop_table("portal_ticket_use")
    op.drop_constraint("uq_app_user_portal_sub", "app_user", type_="unique")
    op.drop_column("app_user", "portal_sub")
