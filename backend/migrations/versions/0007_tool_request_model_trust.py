"""tool_requests.model_trust — persist model calibration across the approval queue

A tool call from a lower-calibration model is gated with its model-trust discount.
When such a call requires human approval it is queued; the approval recheck must
re-apply the same discount, so the calibration has to survive the round-trip.
Adds ``tool_requests.model_trust`` (default 1.0 for existing rows).

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-30 13:00:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007"
down_revision: Union[str, Sequence[str], None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "tool_requests",
        sa.Column(
            "model_trust",
            sa.Float(),
            nullable=False,
            server_default="1.0",
        ),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("tool_requests", "model_trust")
