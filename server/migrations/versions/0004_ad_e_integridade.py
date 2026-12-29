"""login pelo AD e integridade dos agentes (Fase 6)

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-04 15:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('admin_users', schema=None) as batch_op:
        batch_op.add_column(sa.Column('auth_source', sa.String(length=8), nullable=False, server_default='local'))
        batch_op.add_column(sa.Column('display_name', sa.String(length=128), nullable=True))
    with op.batch_alter_table('agents', schema=None) as batch_op:
        batch_op.add_column(sa.Column('integrity', sa.String(length=12), nullable=True))
        batch_op.add_column(sa.Column('clipboard_guards', sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('agents', schema=None) as batch_op:
        batch_op.drop_column('clipboard_guards')
        batch_op.drop_column('integrity')
    with op.batch_alter_table('admin_users', schema=None) as batch_op:
        batch_op.drop_column('display_name')
        batch_op.drop_column('auth_source')
