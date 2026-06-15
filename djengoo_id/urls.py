"""
URL configuration for Djengoo authentication in client app
"""

from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from . import views

app_name = 'djengoo_id'

urlpatterns = [
    path('login/', views.djengoo_login, name='login'),
    path('callback/', views.callback, name='callback'),
    path("callback", views.callback, name="callback_no_slash"),
    path('logout/', views.logout_view, name='logout'),
    path('token-info/', views.token_info, name='token_info'),
    path('refresh-token/', TokenRefreshView.as_view(), name='refresh_token'),
]
