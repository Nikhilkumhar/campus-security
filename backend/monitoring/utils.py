from .models import IPLog


def get_client_ip(request):
    """Find out which IP address sent the request."""
    forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def update_ip_log(ip, failed=False):
    """Count requests (and failed logins) for each IP address."""
    if not ip:
        return
    record, _ = IPLog.objects.get_or_create(ip_address=ip)
    record.request_count += 1
    if failed:
        record.failed_attempts += 1
    record.save()