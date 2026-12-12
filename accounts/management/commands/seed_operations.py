from django.core.management.base import BaseCommand
from django.utils.text import slugify
from accounts.models import Operation
DEFAULTS=[('Civil Maintenance','Civil repair, construction and maintenance.'),('Electrical','Electrical installation and maintenance.'),('Mechanical','Mechanical maintenance and equipment work.'),('Housekeeping','Cleaning and housekeeping services.'),('Security Services','Contract security personnel services.'),('Transportation','Vehicle and transport services.'),('Loading and Unloading','Material handling and loading/unloading.'),('Catering','Food and catering services.'),('IT and Networking','Computer, software and network support.'),('Other','Other approved operations.')]
class Command(BaseCommand):
    help='Create initial vendor operation categories.'
    def handle(self,*args,**kwargs):
        for name,desc in DEFAULTS: Operation.objects.update_or_create(slug=slugify(name),defaults={'name':name,'description':desc,'is_active':True})
        self.stdout.write(self.style.SUCCESS('Operation categories are ready.'))
