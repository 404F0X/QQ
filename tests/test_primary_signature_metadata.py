"""MODEL actual Python selection/digest path; adapter math/host boundaries stubbed."""
from contextlib import ExitStack, nullcontext
import hashlib
from unittest.mock import patch

import pytest
from test_primary_request_fingerprint import model_signer
from qq_nt_replica.primary_material import caller_context
from qq_nt_replica.primary_signature_result import PrimarySignatureResult, encode_signature_field24
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_signer import CallerProfile


@pytest.mark.parametrize('enabled,expiry,want_cache', [(1, 1000, True), (0, 1000, False), (1, 0, False)])
def test_success_metadata_tracks_actual_selection_even_equal_fallback(enabled, expiry, want_cache):
    signer = model_signer()
    signer.profile = CallerProfile(b'MODEL-device', b'MODEL-host-profile')
    # Same bytes deliberately: hash equality alone cannot prove cache selection.
    material = b'MODEL-cache\0full-bytes'
    signer.response_cache.value = material
    signer.response_cache.expiry = expiry
    signer.provider_material.features[1] = enabled
    signer._caller_host_value = lambda: (b'host', False)
    signer.provider_material.caller_values = lambda *args: (b'device', material)
    def adapter(a, b, command, policy, d, **kwargs):
        if False: yield
        return b'MODEL-sign'
    signer.runtime._execute_caller_adapter_continued = adapter
    command, payload = b'MODEL.command', b'body'
    try:
        with ExitStack() as patches:
            patches.enter_context(patch('qq_nt_replica.primary_caller.prepare'))
            patches.enter_context(patch('qq_nt_replica.primary_sign_lifecycle.public_call', side_effect=lambda owner: nullcontext()))
            patches.enter_context(patch('qq_nt_replica.primary_sign_lifecycle.require_execution_active'))
            patches.enter_context(patch('qq_nt_replica.primary_sign_lifecycle.release_command'))
            patches.enter_context(patch('qq_nt_replica.primary_public_entry_tail.prepare', return_value=0))
            patches.enter_context(patch('qq_nt_replica.primary_response_refresh._predicate_message'))
            patches.enter_context(patch('qq_nt_replica.primary_response_refresh.refresh'))
            patches.enter_context(patch('qq_nt_replica.primary_response_refresh.refresh_needed', return_value=False))
            iterator = signer._sign_continued(command, payload, now=10, result_kind='result')
            with pytest.raises(StopIteration) as returned:
                next(iterator)
        result = returned.value.value
        meta = result.metadata
        assert (result.sign, result.extra, result.token) == (b'MODEL-sign', material, caller_context((b'', b'host', b'device')))
        assert meta.runtime_identity == id(signer.runtime)
        assert meta.material_sha256 == hashlib.sha256(material).hexdigest()
        assert meta.material_length == len(material)
        assert (meta.cache_selected is True) == want_cache
        assert meta.command_sha256 == hashlib.sha256(command).hexdigest()
        assert meta.payload_sha256 == hashlib.sha256(payload).hexdigest()
        digest = hashlib.md5(result.extra + result.token + payload).digest()
        assert meta.digest_sha256 == hashlib.sha256(digest).hexdigest()
        legacy = PrimarySignatureResult(result.sign, result.extra, result.token)
        assert legacy.metadata is None and result == legacy
        assert encode_signature_field24(result) == encode_signature_field24(legacy)
    finally:
        dispose_model_allocator(signer.runtime)
