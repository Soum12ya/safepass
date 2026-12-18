from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [('accounts', '0014_worker_vendor_optional')]
    operations = [migrations.AlterField(
        model_name='worker', name='worker_type',
        field=models.CharField(choices=[('CONTRACT','Contract Worker'),('DAILY_WAGE','Daily Wage Worker'),('TECHNICAL','Technical Worker'),('SUPERVISOR','Supervisor'),('DRIVER','Driver'),('HELPER','Helper'),('BOTH','Driver & Helper'),('OTHER','Other')], max_length=20),
    )]
