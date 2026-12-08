import pytest
from pydantic import ValidationError

from app.schemas import MeetingNote, parse_json_text


def test_parse_json_strips_code_fence():
    raw = '```json\n{"title": "周会", "attendees": []}\n```'
    assert parse_json_text(raw) == '{"title": "周会", "attendees": []}'


def test_parse_json_extracts_object_from_chatter():
    raw = '好的，结果如下：{"title": "周会"} 以上。'
    assert parse_json_text(raw) == '{"title": "周会"}'


def test_parse_json_raises_without_object():
    with pytest.raises(ValueError):
        parse_json_text("模型什么都没输出")


def test_meeting_note_defaults_and_validation():
    note = MeetingNote.model_validate({"title": "周会"})
    assert note.attendees == []
    assert note.action_items == []

    with pytest.raises(ValidationError):
        MeetingNote.model_validate({"attendees": ["只有人没有标题"]})
