"""alert configurations and cooldowns

Revision ID: 0002_alert_configurations_and_cooldowns
Revises: 0001_legacy_baseline
Create Date: 2026-11-25 00:01:00.000000

Step 4B addition:
Adds dedicated per-machine alert email configuration and per-machine, per-alert-type
cooldown tracking with reservation tokens to ensure notification reliability and prevent
email flooding during persistent sensor threshold breaches.
"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '0002_alert_configurations_and_cooldowns'
down_revision = '0001_legacy_baseline'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. alert_configurations
    op.create_table(
        'alert_configurations',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=False),
        sa.Column('emails', sa.String(), nullable=False),
        sa.Column('smtp_server', sa.String(), nullable=True),
        sa.Column('smtp_port', sa.Integer(), nullable=True),
        sa.Column('smtp_username', sa.String(), nullable=True),
        sa.Column('use_ssl', sa.Boolean(), nullable=True),
        sa.Column('cooldown_hours', sa.Float(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_alert_configurations_id', 'alert_configurations', ['id'], unique=False)
    op.create_index('ix_alert_configurations_machine_id', 'alert_configurations', ['machine_id'], unique=True)

    # 2. alert_cooldowns
    op.create_table(
        'alert_cooldowns',
        sa.Column('id', sa.Integer(), nullable=False, primary_key=True),
        sa.Column('machine_id', sa.String(), nullable=False),
        sa.Column('alert_type', sa.String(), nullable=False),
        sa.Column('last_sent', sa.DateTime(), nullable=False),
        sa.Column('reservation_token', sa.String(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('machine_id', 'alert_type', name='uq_machine_alert_type'),
    )
    op.create_index('ix_alert_cooldowns_id', 'alert_cooldowns', ['id'], unique=False)
    op.create_index('ix_alert_cooldowns_machine_id', 'alert_cooldowns', ['machine_id'], unique=False)
    op.create_index('ix_alert_cooldowns_alert_type', 'alert_cooldowns', ['alert_type'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_alert_cooldowns_alert_type', table_name='alert_cooldowns')
    op.drop_index('ix_alert_cooldowns_machine_id', table_name='alert_cooldowns')
    op.drop_index('ix_alert_cooldowns_id', table_name='alert_cooldowns')
    op.drop_table('alert_cooldowns')

    op.drop_index('ix_alert_configurations_machine_id', table_name='alert_configurations')
    op.drop_index('ix_alert_configurations_id', table_name='alert_configurations')
    op.drop_table('alert_configurations')
