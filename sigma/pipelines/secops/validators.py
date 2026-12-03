def is_valid_udm_field(field_path: str, udm_schema: dict) -> bool:
    """
    Check if a field path is valid according to the UDM schema.

    Args:
        field_path (str): The field path to validate.
        udm_schema (dict): The UDM schema to validate against.

    Returns:
        bool: True if the field path is valid, False otherwise.
    """

    parts = field_path.split(".")
    if not parts:
        return False

    # Start traversal
    current_level = None

    # Check if part[0] in GroupedFields
    if len(parts) == 1 and parts[0] in udm_schema["GroupedFields"]:
        return True
    # Check if the first part is a noun
    if parts[0] in udm_schema["Nouns"]:
        current_level = udm_schema["TopLevelFields"]["noun"]
        parts = parts[1:]
    elif parts[0] in udm_schema["TopLevelFields"]:
        current_level = udm_schema["TopLevelFields"][parts[0]]
        parts = parts[1:]
    else:
        return False

    # Every remaining part must name a field at the current level. A field whose type
    # has no fields of its own (a string, a number, an enum, a timestamp) ends the
    # path: any part after it makes the whole name invalid. The whole name must be
    # checked, because the backend writes field names into the query as they are.
    for part in parts:
        if current_level is None or part not in current_level:
            return False
        field_type = current_level[part]
        if isinstance(field_type, dict):
            # Fields listed inline in the schema.
            current_level = field_type
        elif isinstance(field_type, str):
            if field_type.startswith("@enum:"):
                current_level = None
            else:
                # A message type, written "@name" or "name", has its fields in
                # "Subtypes". Primitive types such as "string" have no entry there.
                current_level = udm_schema["Subtypes"].get(field_type.removeprefix("@"))
        else:
            return False
    return True


def udm_enum_values(field_path: str, udm_schema: dict) -> list[str] | None:
    """
    Return the names of the enum that a UDM field holds, or None if the field isn't an enum field.

    A leading event variable such as "$event1." is ignored. A field that isn't in the schema
    gives None, as does one that holds a message, a string or any other type.

    Args:
        field_path (str): The field path, such as "metadata.event_type".
        udm_schema (dict): The UDM schema that holds the field types and the "Enums" lists.
    """
    if field_path.startswith("$"):
        field_path = field_path.partition(".")[2]
    if not is_valid_udm_field(field_path, udm_schema):
        return None
    parts = field_path.split(".")
    if len(parts) < 2:
        return None
    current_level = udm_schema["TopLevelFields"]["noun" if parts[0] in udm_schema["Nouns"] else parts[0]]
    field_type = None
    for part in parts[1:]:
        field_type = current_level[part]
        if isinstance(field_type, dict):
            current_level = field_type
        elif isinstance(field_type, str) and not field_type.startswith("@enum:"):
            current_level = udm_schema["Subtypes"].get(field_type.removeprefix("@"))
    if isinstance(field_type, str) and field_type.startswith("@enum:"):
        return udm_schema["Enums"].get(field_type.removeprefix("@enum:"))
    return None


def is_valid_udm_field_value(field_path: str, value, udm_schema) -> bool:
    parts = field_path.split(".")
    if not parts:
        return False

    # Start traversal
    current_level = None

    if parts[0] in udm_schema["Nouns"]:
        current_level = udm_schema["TopLevelFields"]["noun"]
        parts = parts[1:]
    elif parts[0] in udm_schema["TopLevelFields"]:
        current_level = udm_schema["TopLevelFields"][parts[0]]
        parts = parts[1:]
    else:
        return False

    for part in parts[:-1]:  # Traverse until the second-to-last part
        if isinstance(current_level, dict) and part in current_level:
            field_type = current_level[part]
            if isinstance(field_type, str):
                if field_type.startswith("@"):
                    subtype_name = field_type[1:]
                    current_level = udm_schema["Subtypes"].get(subtype_name, {})
                else:
                    current_level = udm_schema["Subtypes"].get(field_type, {})
            elif isinstance(field_type, dict):
                current_level = field_type
            else:
                return False
        else:
            return False

    # Check the last part
    last_part = parts[-1]
    if isinstance(current_level, dict) and last_part in current_level:
        field_type = current_level[last_part]
        if isinstance(field_type, str):
            if field_type.startswith("@enum:"):
                enum_name = field_type[len("@enum:") :]
                enum_values = udm_schema["Enums"].get(enum_name, [])
                return value in enum_values
            elif field_type in udm_schema["Enums"]:
                enum_values = udm_schema["Enums"][field_type]
                return value in enum_values
            else:
                return check_value_type(value, field_type)
        elif isinstance(field_type, dict):
            return isinstance(value, str)  # For complex types, just check if it's a string

    return False


def check_value_type(value, expected_type):
    if expected_type == "string":
        return isinstance(value, str)
    elif expected_type in ["integer", "int64"]:
        if isinstance(value, int):
            return True
        elif isinstance(value, str):
            try:
                int(value)
                return True
            except ValueError:
                return False
        else:
            return False
    elif expected_type == "boolean":
        if isinstance(value, bool):
            return True
        elif isinstance(value, str):
            return value.lower() in ["true", "false"]
        else:
            return False
    elif expected_type == "list":
        return isinstance(value, list)
    else:
        return True  # For unknown types, assume it's valid
