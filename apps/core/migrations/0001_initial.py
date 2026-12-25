"""Initial migration for apps.core (CodeSequence)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="CodeSequence",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("prefix", models.CharField(max_length=16)),
                ("year", models.PositiveSmallIntegerField()),
                ("last_value", models.PositiveIntegerField(default=0)),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(
                        fields=("prefix", "year"),
                        name="code_sequence_prefix_year_uniq",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("prefix", ""), _negated=True),
                        name="code_sequence_prefix_nonempty",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("year__gte", 0)),
                        name="code_sequence_year_nonneg",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("last_value__gte", 0)),
                        name="code_sequence_last_value_nonneg",
                    ),
                ],
            },
        ),
    ]
