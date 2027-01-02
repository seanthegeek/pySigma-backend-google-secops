import json
from importlib import resources

from sigma.processing.conditions import (
    IncludeFieldCondition,
    RuleProcessingStateCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem

from .firewall import FirewallActionTransformation
from .hashes import IMPORT_HASH_FIELD, TARGET_FILE_IMPORT_HASH_FIELD, VIRUSTOTAL_IMPORT_HASH_FIELD
from .mappings import enum_mappings
from .network import NetworkCategoryValueTransformation
from .postprocessing import PrependMetadataPostprocessingTransformation
from .sysmon import sysmon_items
from .transformations import (
    ConvertAccessMaskTransformation,
    ConvertDnsClassTransformation,
    ConvertDnsRecordTypeTransformation,
    ConvertDnsResponseCodeTransformation,
    ConvertEnumValueTransformation,
    ConvertIntegrityLevelTransformation,
    ConvertSysmonRegistryEventTypeTransformation,
    DropEmptyTextTransformation,
    EnsureValidUDMFieldsTransformation,
    EventTypeFieldMappingTransformation,
    GroupedAliasFieldNameTransformation,
    RemoveHashAlgoFromValueTransformation,
    SetPrependMetadataTransformation,
    SetRuleEventSourceTransformation,
)
from .web import UrlConditionTransformation
from .zeek import ZeekBooleanTransformation

# LOAD UDM SCHEMA
udm_schema = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)


# PROCESSING ITEM FACTORY FUNCTIONS
# These factories create fresh instances for each pipeline instantiation.


def _drop_empty_text_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_drop_empty_text",
        transformation=DropEmptyTextTransformation(),
    )


def _set_prepend_metadata_proc_item(prepend_metadata: bool = True) -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_set_prepend_metadata",
        transformation=SetPrependMetadataTransformation(prepend_metadata),
    )


def _set_event_source_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_set_event_source",
        transformation=SetRuleEventSourceTransformation(udm_schema),
    )


def _convert_sysmon_registry_event_type_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_sysmon_registry_event_type",
        transformation=ConvertSysmonRegistryEventTypeTransformation(udm_schema),
    )


def _firewall_action_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_firewall_action",
        transformation=FirewallActionTransformation(),
    )


def _url_condition_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_url_condition",
        transformation=UrlConditionTransformation(),
    )


def _zeek_boolean_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_zeek_boolean",
        transformation=ZeekBooleanTransformation(),
    )


def _network_category_value_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_network_category_value",
        transformation=NetworkCategoryValueTransformation(),
    )


def _event_type_field_mapping_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_event_type_field_mappings",
        transformation=EventTypeFieldMappingTransformation(),
    )


def _convert_integrity_level_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_integrity_level",
        transformation=ConvertIntegrityLevelTransformation(),
    )


def _convert_access_mask_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_access_mask",
        transformation=ConvertAccessMaskTransformation(),
    )


def _convert_dns_record_type_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_dns_record_type",
        transformation=ConvertDnsRecordTypeTransformation(),
    )


def _convert_dns_class_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_dns_class",
        transformation=ConvertDnsClassTransformation(),
    )


def _convert_dns_response_code_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_dns_response_code",
        transformation=ConvertDnsResponseCodeTransformation(),
    )


def _convert_enum_values_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_convert_enum_values",
        transformation=ConvertEnumValueTransformation(),
        field_name_conditions=[
            IncludeFieldCondition(list(enum_mappings.keys())),
        ],
    )


def _grouped_alias_field_name_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_grouped_alias_field_names",
        transformation=GroupedAliasFieldNameTransformation(udm_schema),
    )


def _udm_validation_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_udm_validation",
        transformation=EnsureValidUDMFieldsTransformation(udm_schema),
    )


def _remove_hash_algo_from_hashes_proc_item() -> ProcessingItem:
    return ProcessingItem(
        identifier="secops_remove_hash_algo_from_hashes",
        transformation=RemoveHashAlgoFromValueTransformation(),
        field_name_conditions=[
            IncludeFieldCondition(
                ["hash", IMPORT_HASH_FIELD, VIRUSTOTAL_IMPORT_HASH_FIELD, TARGET_FILE_IMPORT_HASH_FIELD]
            ),
        ],
    )


def _prepend_metadata_postprocessing_item() -> QueryPostprocessingItem:
    return QueryPostprocessingItem(
        identifier="secops_prepend_metadata_postprocessing",
        transformation=PrependMetadataPostprocessingTransformation(),
        rule_conditions=[RuleProcessingStateCondition(key="prepend_metadata", val=True)],
    )


def secops_udm_pipeline(prepend_metadata: bool = True) -> ProcessingPipeline:
    return ProcessingPipeline(
        name="Google SecOps UDM Pipeline",
        priority=20,
        items=[
            _drop_empty_text_proc_item(),
            _set_prepend_metadata_proc_item(prepend_metadata),
            _set_event_source_proc_item(),
            _convert_sysmon_registry_event_type_proc_item(),
            *sysmon_items(named=True),
            _firewall_action_proc_item(),
            _url_condition_proc_item(),
            _zeek_boolean_proc_item(),
            _network_category_value_proc_item(),
            _event_type_field_mapping_proc_item(),
            _grouped_alias_field_name_proc_item(),
            _udm_validation_proc_item(),
            _convert_integrity_level_proc_item(),
            _convert_access_mask_proc_item(),
            _convert_dns_record_type_proc_item(),
            _convert_dns_class_proc_item(),
            _convert_dns_response_code_proc_item(),
            _convert_enum_values_proc_item(),
            _remove_hash_algo_from_hashes_proc_item(),
        ],
        postprocessing_items=[_prepend_metadata_postprocessing_item()],
        allowed_backends=["secops"],
    )
