from django.urls import path

from .views import (
    create_session,
    list_sessions,
    session_detail,
    update_session,
    list_messages,
    run_action,
    send_message,
)

urlpatterns = [
    path("sessions/", create_session, name="chat_create_session"),
    path("sessions/list/", list_sessions, name="chat_list_sessions"),
    path("sessions/<int:session_id>/", session_detail, name="chat_session_detail"),
    path("sessions/<int:session_id>/update/", update_session, name="chat_update_session"),
    path("sessions/<int:session_id>/messages/", list_messages, name="chat_list_messages"),
    path("sessions/<int:session_id>/send/", send_message, name="chat_send_message"),
    path("sessions/<int:session_id>/actions/", run_action, name="chat_run_action"),
]
