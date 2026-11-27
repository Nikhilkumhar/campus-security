from django.contrib.auth.models import User
from rest_framework import serializers
from .models import UserProfile, ActivityLog, SecurityAlert, LoginLog, IPLog


class RegisterSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=150)
    email = serializers.EmailField(required=False, allow_blank=True)
    password = serializers.CharField(write_only=True, min_length=8)
    # Only student and faculty can self-register. Admins are created by us.
    role = serializers.ChoiceField(choices=['student', 'faculty'], default='student')
    department = serializers.CharField(required=False, allow_blank=True)

    def validate_username(self, value):
        if User.objects.filter(username=value).exists():
            raise serializers.ValidationError("This username is already taken.")
        return value

    def create(self, validated_data):
        role = validated_data.pop('role')
        department = validated_data.pop('department', '')
        user = User.objects.create_user(**validated_data)
        UserProfile.objects.create(user=user, role=role, department=department)
        return user


class ActivitySerializer(serializers.ModelSerializer):
    class Meta:
        model = ActivityLog
        fields = ['id', 'action', 'details', 'ip_address', 'timestamp']
        read_only_fields = ['id', 'ip_address', 'timestamp']


class SecurityAlertSerializer(serializers.ModelSerializer):
    username = serializers.SerializerMethodField()

    def get_username(self, obj):
        if obj.user:
            return obj.user.username
        # Failed login: the account is not verified, so use the name that was typed
        typed = obj.message.split(':', 1)[0].strip()
        if not typed or typed == 'Unknown user':
            return 'Unknown'
        return f"{typed} (not verified)"

    class Meta:
        model = SecurityAlert
        fields = ['id', 'username', 'alert_type', 'severity', 'message',
                  'ip_address', 'is_resolved', 'created_at']


class LoginLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = LoginLog
        fields = ['id', 'username_tried', 'ip_address', 'success', 'timestamp']


class IPLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = IPLog
        fields = ['id', 'ip_address', 'request_count', 'failed_attempts',
                  'is_blocked', 'first_seen', 'last_seen']