from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion

class Migration(migrations.Migration):
    dependencies = [('accounts', '0012_entitymaster_worker_designation_entity_and_more')]
    operations = [
        migrations.CreateModel(name='BlacklistRecord', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('reason', models.TextField()), ('remarks', models.TextField(blank=True, default='')),
            ('is_active', models.BooleanField(default=True)), ('created_at', models.DateTimeField(auto_now_add=True)),
            ('updated_at', models.DateTimeField(auto_now=True)), ('reverted_at', models.DateTimeField(blank=True, null=True)),
            ('party', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='blacklist_records', to='accounts.party')),
            ('worker', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='blacklist_records', to='accounts.worker')),
            ('created_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='created_blacklist_records', to=settings.AUTH_USER_MODEL)),
            ('reverted_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='reverted_blacklist_records', to=settings.AUTH_USER_MODEL)),
        ], options={'ordering': ['-created_at']}),
        migrations.CreateModel(name='SuspensionRecord', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('reason', models.TextField()), ('start_date', models.DateField()), ('end_date', models.DateField(blank=True, null=True)),
            ('remarks', models.TextField(blank=True, default='')), ('is_active', models.BooleanField(default=True)),
            ('created_at', models.DateTimeField(auto_now_add=True)), ('updated_at', models.DateTimeField(auto_now=True)),
            ('reinstated_at', models.DateTimeField(blank=True, null=True)),
            ('party', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='suspension_records', to='accounts.party')),
            ('worker', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='suspension_records', to='accounts.worker')),
            ('created_by', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='created_suspension_records', to=settings.AUTH_USER_MODEL)),
            ('reinstated_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='reinstated_suspension_records', to=settings.AUTH_USER_MODEL)),
        ], options={'ordering': ['-created_at']}),
        migrations.AddConstraint(model_name='blacklistrecord', constraint=models.CheckConstraint(condition=(models.Q(party__isnull=False, worker__isnull=True) | models.Q(party__isnull=True, worker__isnull=False)), name='blacklist_exactly_one_subject')),
        migrations.AddConstraint(model_name='suspensionrecord', constraint=models.CheckConstraint(condition=(models.Q(party__isnull=False, worker__isnull=True) | models.Q(party__isnull=True, worker__isnull=False)), name='suspension_exactly_one_subject')),
    ]
