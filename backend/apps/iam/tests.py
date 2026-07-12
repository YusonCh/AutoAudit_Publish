from django.test import SimpleTestCase

from .supported_models import find_supported_llm_model, normalize_supported_model_id


class SupportedModelTests(SimpleTestCase):
    def test_legacy_deepseek_aliases_normalize_to_provider_model_ids(self):
        self.assertEqual(normalize_supported_model_id("v4-flash"), "deepseek-v4-flash")
        self.assertEqual(normalize_supported_model_id("v4-pro"), "deepseek-v4-pro")

    def test_legacy_aliases_are_still_supported_for_saved_configs(self):
        self.assertEqual(find_supported_llm_model("v4-flash").id, "deepseek-v4-flash")
        self.assertEqual(find_supported_llm_model("v4-pro").id, "deepseek-v4-pro")
