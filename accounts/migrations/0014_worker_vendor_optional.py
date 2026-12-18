from django.db import migrations, models
import django.db.models.deletion

class Migration(migrations.Migration):
    dependencies = [('accounts', '0013_blacklistrecord_suspensionrecord')]
    operations = [migrations.AlterField(
        model_name='worker', name='vendor',
        field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='workers', to='accounts.vendorprofile'),
    )]
