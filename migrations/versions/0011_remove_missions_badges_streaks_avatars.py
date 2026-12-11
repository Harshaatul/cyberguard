"""remove the Mission Center, badges, streaks and avatars

These four features were not in the Stage-I project report, so they were removed to keep
the project to its reported scope. XP, levels, ranks and coins stay.

Upgrade
- drops the mission tables (missions, mission_steps, user_missions, user_mission_steps)
- drops the badge and streak tables (badges, user_badges, activity_days)
- drops user_profiles.avatar_key, current_streak, longest_streak, onboarding_done
- drops courses.badge_code
- deletes old notifications about badges, missions and streaks (their links no longer exist)
XP already earned stays in xp_ledger and in each player's total: nobody loses XP.

Downgrade recreates the empty tables and columns (the deleted rows do not come back).

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-11
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0011'
down_revision: Union[str, None] = '0010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("DELETE FROM notifications WHERE kind IN ('badge', 'mission', 'streak')")

    # Child tables first, so no foreign key points at a table that is already gone (MySQL checks this).
    op.drop_table('user_mission_steps')
    op.drop_table('user_missions')
    op.drop_table('mission_steps')
    op.drop_table('missions')
    op.drop_table('user_badges')
    op.drop_table('badges')
    op.drop_table('activity_days')

    with op.batch_alter_table('courses', schema=None) as batch_op:
        batch_op.drop_column('badge_code')

    with op.batch_alter_table('user_profiles', schema=None) as batch_op:
        batch_op.drop_column('avatar_key')
        batch_op.drop_column('current_streak')
        batch_op.drop_column('longest_streak')
        batch_op.drop_column('onboarding_done')


def downgrade() -> None:
    with op.batch_alter_table('user_profiles', schema=None) as batch_op:
        batch_op.add_column(sa.Column('avatar_key', sa.String(length=40), nullable=False, server_default='sentinel'))
        batch_op.add_column(sa.Column('current_streak', sa.Integer(), nullable=False, server_default='0'))
        batch_op.add_column(sa.Column('longest_streak', sa.Integer(), nullable=False, server_default='0'))
        # Existing players had already finished onboarding, so they are marked done.
        batch_op.add_column(sa.Column('onboarding_done', sa.Boolean(), nullable=False, server_default=sa.true()))

    with op.batch_alter_table('courses', schema=None) as batch_op:
        batch_op.add_column(sa.Column('badge_code', sa.String(length=60), nullable=True))

    op.create_table('badges',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('code', sa.String(length=60), nullable=False),
    sa.Column('name', sa.String(length=80), nullable=False),
    sa.Column('description', sa.String(length=255), nullable=False),
    sa.Column('rarity', sa.String(length=20), nullable=False),
    sa.Column('icon', sa.String(length=40), nullable=False),
    sa.Column('criteria_type', sa.String(length=40), nullable=False),
    sa.Column('criteria_params_json', sa.JSON(), nullable=False),
    sa.Column('xp_reward', sa.Integer(), nullable=False),
    sa.Column('coin_reward', sa.Integer(), nullable=False),
    sa.Column('sort_order', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code')
    )

    op.create_table('user_badges',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('badge_id', sa.Integer(), nullable=False),
    sa.Column('earned_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['badge_id'], ['badges.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'badge_id', name='uq_user_badge')
    )
    with op.batch_alter_table('user_badges', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_user_badges_user_id'), ['user_id'], unique=False)

    op.create_table('activity_days',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('day', sa.Date(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'day', name='uq_activity_user_day')
    )
    with op.batch_alter_table('activity_days', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_activity_days_user_id'), ['user_id'], unique=False)

    op.create_table('missions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('code', sa.String(length=30), nullable=False),
    sa.Column('cadence', sa.String(length=10), nullable=False),
    sa.Column('title', sa.String(length=120), nullable=False),
    sa.Column('difficulty', sa.String(length=20), nullable=False),
    sa.Column('icon', sa.String(length=40), nullable=False),
    sa.Column('order', sa.Integer(), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('content_json', sa.JSON(), nullable=False),
    sa.Column('requires_json', sa.JSON(), nullable=False),
    sa.Column('xp_reward', sa.Integer(), nullable=False),
    sa.Column('coin_reward', sa.Integer(), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code')
    )

    op.create_table('mission_steps',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('mission_id', sa.Integer(), nullable=False),
    sa.Column('key', sa.String(length=40), nullable=False),
    sa.Column('order', sa.Integer(), nullable=False),
    sa.Column('title', sa.String(length=160), nullable=False),
    sa.Column('instruction', sa.Text(), nullable=False),
    sa.Column('criteria_type', sa.String(length=40), nullable=False),
    sa.Column('criteria_params_json', sa.JSON(), nullable=False),
    sa.Column('target_count', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['mission_id'], ['missions.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('mission_id', 'key', name='uq_mission_step_key')
    )

    op.create_table('user_missions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('mission_id', sa.Integer(), nullable=False),
    sa.Column('period_key', sa.String(length=20), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['mission_id'], ['missions.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'mission_id', 'period_key', name='uq_user_mission_period')
    )
    with op.batch_alter_table('user_missions', schema=None) as batch_op:
        batch_op.create_index('ix_user_missions_user_status', ['user_id', 'status'], unique=False)

    op.create_table('user_mission_steps',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_mission_id', sa.Integer(), nullable=False),
    sa.Column('step_id', sa.Integer(), nullable=False),
    sa.Column('progress_count', sa.Integer(), nullable=False),
    sa.Column('attempts', sa.Integer(), nullable=False),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['step_id'], ['mission_steps.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_mission_id'], ['user_missions.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_mission_id', 'step_id', name='uq_user_mission_step')
    )
