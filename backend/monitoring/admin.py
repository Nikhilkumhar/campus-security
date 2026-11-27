from django.contrib import admin
from .models import UserProfile, LoginLog, ActivityLog, IPLog, ThreatAnalysis, SecurityAlert

admin.site.register(UserProfile)
admin.site.register(LoginLog)
admin.site.register(ActivityLog)
admin.site.register(IPLog)
admin.site.register(ThreatAnalysis)
admin.site.register(SecurityAlert)