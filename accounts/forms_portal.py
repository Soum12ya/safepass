from django import forms
from django.core.exceptions import ValidationError
from .models import BlacklistRecord, SuspensionRecord, Party, Worker

class RestrictionBaseForm(forms.ModelForm):
    subject_type = forms.ChoiceField(choices=(('PARTY','Party'),('WORKER','Driver / Helper')), label='Record type')
    party = forms.ModelChoiceField(queryset=Party.objects.filter(is_active=True), required=False)
    worker = forms.ModelChoiceField(queryset=Worker.objects.filter(is_active=True), required=False, label='Driver / Helper')
    class Meta:
        fields = ('subject_type','party','worker','reason','remarks')
        widgets = {'reason': forms.Textarea(attrs={'rows':3}), 'remarks': forms.Textarea(attrs={'rows':2})}
    def clean(self):
        data=super().clean(); kind=data.get('subject_type'); party=data.get('party'); worker=data.get('worker')
        if kind=='PARTY' and (not party or worker): raise ValidationError('Select exactly one party.')
        if kind=='WORKER' and (not worker or party): raise ValidationError('Select exactly one worker.')
        return data
    def save(self, commit=True):
        obj=super().save(commit=False)
        if self.cleaned_data['subject_type']=='PARTY': obj.worker=None
        else: obj.party=None
        if commit: obj.save()
        return obj

class BlacklistRecordForm(RestrictionBaseForm):
    class Meta(RestrictionBaseForm.Meta): model=BlacklistRecord

class SuspensionRecordForm(RestrictionBaseForm):
    start_date=forms.DateField(widget=forms.DateInput(attrs={'type':'date'}))
    end_date=forms.DateField(required=False,widget=forms.DateInput(attrs={'type':'date'}))
    class Meta(RestrictionBaseForm.Meta):
        model=SuspensionRecord
        fields=('subject_type','party','worker','reason','start_date','end_date','remarks')
