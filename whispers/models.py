import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


class Whisper(models.Model):
    """
    Stores an encrypted whisper. The server NEVER sees plaintext.
    The encryption key lives only in the URL fragment (#key) which
    is never sent to the server.
    """

    class ExpiryChoices(models.TextChoices):
        FIVE_MINUTES = "5m", "5 Minutes"
        ONE_HOUR = "1h", "1 Hour"
        ONE_DAY = "1d", "1 Day"
        ONE_WEEK = "1w", "1 Week"
        ONE_MONTH = "1M", "1 Month"

    class ModeChoices(models.TextChoices):
        SEND = "send", "Send"
        RECEIVE = "receive", "Receive"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    submit_token = models.UUIDField(
        null=True,
        blank=True,
        unique=True,
        editable=False,
        help_text="Write-only capability for receive-mode submit links (distinct from id)",
    )
    mode = models.CharField(
        max_length=7,
        choices=ModeChoices.choices,
        default=ModeChoices.SEND,
    )
    max_views = models.PositiveIntegerField(
        default=1,
        help_text=(
            "Number of successful reveals before the whisper self-destructs. "
            "1 = burn after first read; 0 = unlimited (no view-based destruction)."
        ),
    )
    allowed_cidr = models.CharField(
        max_length=43,
        blank=True,
        default="",
        help_text="IP or CIDR restricting who can view (send) or submit (receive)",
    )
    require_auth_view = models.BooleanField(
        default=False,
        help_text="Require authentication to view/retrieve this whisper",
    )
    require_auth_submit = models.BooleanField(
        default=False,
        help_text="Require authentication to submit to this receive-mode request",
    )
    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="created_whispers",
    )
    creator_only = models.BooleanField(default=False)
    allowed_readers = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="readable_whispers",
    )
    notify_email = models.EmailField(
        max_length=254,
        blank=True,
        default="",
        help_text="Email address to notify (receiver in send mode, creator in receive mode)",
    )
    expiry_option = models.CharField(
        max_length=5,
        choices=ExpiryChoices.choices,
        default=ExpiryChoices.ONE_DAY,
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Whisper {self.id} (created {self.created_at})"

    @property
    def is_expired(self):
        if self.expires_at is None:
            return False
        return timezone.now() >= self.expires_at

    @property
    def burn_after_read(self):
        """Convenience flag — True when this whisper is destroyed after the first reveal."""
        return self.max_views == 1

    @property
    def is_unlimited_views(self):
        return self.max_views == 0


class HourlyWhisperStats(models.Model):
    bucket_start = models.DateTimeField(primary_key=True)
    sends = models.PositiveBigIntegerField(default=0)
    receives = models.PositiveBigIntegerField(default=0)
    reveals = models.PositiveBigIntegerField(default=0)
    burn_after_read = models.PositiveBigIntegerField(default=0)
    expiry_5m = models.PositiveBigIntegerField(default=0)
    expiry_1h = models.PositiveBigIntegerField(default=0)
    expiry_1d = models.PositiveBigIntegerField(default=0)
    expiry_1w = models.PositiveBigIntegerField(default=0)
    expiry_1M = models.PositiveBigIntegerField(default=0)

    def __str__(self):
        return f"Hourly whisper stats {self.bucket_start}"


class ApiToken(models.Model):
    """API token for the CLI and browser extension. Only a SHA-256 hash of the token is stored."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_tokens")
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    client_name = models.CharField(max_length=64)
    scopes = models.CharField(max_length=200, help_text="Space-separated scopes granted to this token")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"API token {self.pk} ({self.client_name})"

    @property
    def scope_list(self):
        return self.scopes.split()

    @property
    def is_expired(self):
        return timezone.now() >= self.expires_at


class ApiAuthorizationCode(models.Model):
    """Short-lived, single-use code from the loopback + PKCE sign-in, stored hashed.

    Used codes are kept while their token exists so a replayed code can revoke the token.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="api_authorization_codes",
    )
    code_hash = models.CharField(max_length=64, unique=True, editable=False)
    client_name = models.CharField(max_length=64)
    scopes = models.CharField(max_length=200)
    code_challenge = models.CharField(max_length=43)
    redirect_uri = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    token = models.ForeignKey(
        ApiToken,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="authorization_codes",
    )

    def __str__(self):
        return f"API authorization code {self.pk} ({self.client_name})"
