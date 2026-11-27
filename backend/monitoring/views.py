from datetime import timedelta

from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.db.models import Count
from django.db.models.functions import TruncHour
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .models import LoginLog, ActivityLog, SecurityAlert, IPLog, ThreatAnalysis
from .serializers import (
    RegisterSerializer, ActivitySerializer, SecurityAlertSerializer,
    LoginLogSerializer, IPLogSerializer,
)
from .permissions import IsAdminRole
from .utils import get_client_ip, update_ip_log
from .ml_engine import analyze_event


def get_role(user):
    if user.is_superuser:
        return 'admin'
    try:
        return user.profile.role
    except Exception:
        return 'student'


# ---------- Authentication ----------

@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def register_view(request):
    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=400)
    user = serializer.save()
    return Response({'message': 'Account created', 'username': user.username}, status=201)


@api_view(['POST'])
@authentication_classes([])
@permission_classes([AllowAny])
def login_view(request):
    username = request.data.get('username', '')
    password = request.data.get('password', '')
    ip = get_client_ip(request)

    # Blocked IPs cannot even try to log in
    if ip and IPLog.objects.filter(ip_address=ip, is_blocked=True).exists():
        return Response(
            {'error': 'This IP address is blocked. Contact the administrator.'},
            status=403,
        )

    user = authenticate(username=username, password=password)

    log = LoginLog.objects.create(
        user=user,
        username_tried=username,
        ip_address=ip,
        success=user is not None,
    )
    update_ip_log(ip, failed=(user is None))

    try:
        analyze_event(user, username, ip, login_log=log)
    except Exception as e:
        print("ML error:", e)

    if user is None:
        return Response({'error': 'Invalid username or password'}, status=401)

    token, _ = Token.objects.get_or_create(user=user)
    return Response({
        'token': token.key,
        'username': user.username,
        'role': get_role(user),
    })


@api_view(['POST'])
def logout_view(request):
    ActivityLog.objects.create(
        user=request.user,
        action='logout',
        ip_address=get_client_ip(request),
    )
    request.user.auth_token.delete()
    return Response({'message': 'Logged out'})


# ---------- User activity ----------

@api_view(['GET', 'POST'])
def activity_view(request):
    if request.method == 'POST':
        serializer = ActivitySerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)
        ip = get_client_ip(request)
        activity = serializer.save(user=request.user, ip_address=ip)
        update_ip_log(ip)

        try:
            analyze_event(request.user, request.user.username, ip, activity_log=activity)
        except Exception as e:
            print("ML error:", e)

        return Response(serializer.data, status=201)

    logs = ActivityLog.objects.filter(user=request.user).order_by('-timestamp')[:50]
    return Response(ActivitySerializer(logs, many=True).data)


# ---------- Admin-only APIs ----------

@api_view(['GET'])
@permission_classes([IsAdminRole])
def summary_view(request):
    day_ago = timezone.now() - timedelta(hours=24)
    return Response({
        'total_users': User.objects.count(),
        'logins_24h': LoginLog.objects.filter(timestamp__gte=day_ago).count(),
        'failed_logins_24h': LoginLog.objects.filter(timestamp__gte=day_ago, success=False).count(),
        'open_alerts': SecurityAlert.objects.filter(is_resolved=False).count(),
        'high_alerts': SecurityAlert.objects.filter(is_resolved=False, severity='high').count(),
        'anomalies_24h': ThreatAnalysis.objects.filter(analyzed_at__gte=day_ago, is_anomaly=True).count(),
        'blocked_ips': IPLog.objects.filter(is_blocked=True).count(),
    })


@api_view(['GET'])
@permission_classes([IsAdminRole])
def stats_view(request):
    """Data for the charts."""
    day_ago = timezone.now() - timedelta(hours=24)

    rows = (
        LoginLog.objects.filter(timestamp__gte=day_ago)
        .annotate(hour=TruncHour('timestamp'))
        .values('hour', 'success')
        .annotate(count=Count('id'))
        .order_by('hour')
    )
    timeline = [
        {'hour': r['hour'].isoformat(), 'success': r['success'], 'count': r['count']}
        for r in rows
    ]

    severity = list(
        SecurityAlert.objects.filter(is_resolved=False)
        .values('severity')
        .annotate(count=Count('id'))
    )
    return Response({'timeline': timeline, 'severity': severity})


@api_view(['GET'])
@permission_classes([IsAdminRole])
def alerts_view(request):
    alerts = SecurityAlert.objects.select_related('user').order_by('-created_at')
    if request.query_params.get('unresolved') == 'true':
        alerts = alerts.filter(is_resolved=False)
    return Response(SecurityAlertSerializer(alerts[:200], many=True).data)


@api_view(['POST'])
@permission_classes([IsAdminRole])
def resolve_alert_view(request, alert_id):
    try:
        alert = SecurityAlert.objects.get(id=alert_id)
    except SecurityAlert.DoesNotExist:
        return Response({'error': 'Alert not found'}, status=404)
    alert.is_resolved = True
    alert.save()
    return Response({'message': 'Alert resolved'})


@api_view(['GET'])
@permission_classes([IsAdminRole])
def login_logs_view(request):
    logs = LoginLog.objects.order_by('-timestamp')[:200]
    return Response(LoginLogSerializer(logs, many=True).data)


@api_view(['GET'])
@permission_classes([IsAdminRole])
def ip_logs_view(request):
    logs = IPLog.objects.order_by('-failed_attempts', '-last_seen')[:200]
    return Response(IPLogSerializer(logs, many=True).data)


@api_view(['POST'])
@permission_classes([IsAdminRole])
def toggle_block_ip_view(request, ip_id):
    try:
        record = IPLog.objects.get(id=ip_id)
    except IPLog.DoesNotExist:
        return Response({'error': 'IP not found'}, status=404)
    record.is_blocked = not record.is_blocked
    record.save()
    return Response({'ip_address': record.ip_address, 'is_blocked': record.is_blocked})