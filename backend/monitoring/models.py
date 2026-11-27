from django.db import models
from django.contrib.auth.models import User


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ('student', 'Student'),
        ('faculty', 'Faculty'),
        ('admin', 'Admin'),
    ]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='student')
    department = models.CharField(max_length=100, blank=True)

    def __str__(self):
        return f"{self.user.username} ({self.role})"


class LoginLog(models.Model):
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    username_tried = models.CharField(max_length=150)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    success = models.BooleanField(default=False)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.username_tried} - {'OK' if self.success else 'FAILED'}"


class ActivityLog(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    action = models.CharField(max_length=100)      # e.g. "view_grades", "download_file"
    details = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} - {self.action}"


class IPLog(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    request_count = models.IntegerField(default=0)
    failed_attempts = models.IntegerField(default=0)
    is_blocked = models.BooleanField(default=False)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.ip_address


class ThreatAnalysis(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    login_log = models.ForeignKey(LoginLog, on_delete=models.SET_NULL, null=True, blank=True)
    activity_log = models.ForeignKey(ActivityLog, on_delete=models.SET_NULL, null=True, blank=True)
    anomaly_score = models.FloatField()
    is_anomaly = models.BooleanField(default=False)
    analyzed_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Score {self.anomaly_score:.2f} - {'ANOMALY' if self.is_anomaly else 'normal'}"


class SecurityAlert(models.Model):
    SEVERITY_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
    ]
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    threat = models.ForeignKey(ThreatAnalysis, on_delete=models.SET_NULL, null=True, blank=True)
    alert_type = models.CharField(max_length=100)  # e.g. "Multiple failed logins"
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default='low')
    message = models.TextField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    is_resolved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"[{self.severity}] {self.alert_type}"