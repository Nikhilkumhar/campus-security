from django.urls import path
from . import views

urlpatterns = [
    # Authentication
    path('register/', views.register_view),
    path('login/', views.login_view),
    path('logout/', views.logout_view),

    # User activity
    path('activity/', views.activity_view),

    # Admin only
    path('admin/summary/', views.summary_view),
    path('admin/stats/', views.stats_view),
    path('admin/alerts/', views.alerts_view),
    path('admin/alerts/<int:alert_id>/resolve/', views.resolve_alert_view),
    path('admin/login-logs/', views.login_logs_view),
    path('admin/ip-logs/', views.ip_logs_view),
    path('admin/ip-logs/<int:ip_id>/toggle-block/', views.toggle_block_ip_view),
]