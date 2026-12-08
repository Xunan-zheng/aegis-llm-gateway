
from app.audit import audit_note
from app.schemas import MeetingNote

SOURCE = (
    "11 月 27 日开周会，王敏、李哲参加。"
    "决定下周上线深色模式。李哲 12 月 3 日前给出排期。"
)


def make_note(**overrides) -> MeetingNote:
    data = {
        "title": "周会",
        "meeting_date": "2026-11-27",
        "attendees": ["王敏", "李哲"],
        "decisions": ["下周上线深色模式"],
        "action_items": [
            {"owner": "李哲", "task": "给出排期", "due": "2026-12-03"}
        ],
    }
    data.update(overrides)
    return MeetingNote.model_validate(data)


def test_all_valid() -> None:
    assert audit_note(make_note(), SOURCE) == []


def test_hallucinated_attendee() -> None:
    note = make_note(attendees=["王敏", "李哲", "张三"])
    issues = audit_note(note, SOURCE)

    blocks = [issue for issue in issues if issue.severity == "block"]
    assert len(blocks) == 1
    assert blocks[0].field == "attendees"
    assert "张三" in blocks[0].message


def test_bad_date() -> None:
    note = make_note(meeting_date="2026-13-45")
    issues = audit_note(note, SOURCE)

    assert any(
        issue.field == "meeting_date" and issue.severity == "review"
        for issue in issues
    )


def test_pii_phone_is_masked() -> None:
    note = make_note(
        action_items=[{"owner": "李哲", "task": "联系 13812345678", "due": ""}]
    )
    issues = audit_note(note, SOURCE)

    pii = [issue for issue in issues if issue.layer == "安全"]
    assert len(pii) == 1
    assert "手机号" in pii[0].message
    assert "13812345678" not in pii[0].message   # 必须打码


def test_owner_not_attendee() -> None:
    note = make_note(
        action_items=[{"owner": "赵六", "task": "给出排期", "due": ""}]
    )
    issues = audit_note(note, SOURCE)

    assert any(
        issue.field == "action_items[0].owner" and issue.severity == "warn"
        for issue in issues
    )


def test_id_card_not_reported_as_phone() -> None:
    note = make_note(decisions=["身份证 110101199003071234"])
    issues = audit_note(note, SOURCE)

    labels = [issue.message for issue in issues if issue.layer == "安全"]
    assert len(labels) == 1
    assert "身份证号" in labels[0]
    assert "手机号" not in labels[0]


def test_long_order_number_is_not_pii() -> None:
    note = make_note(decisions=["订单号 113812345678901"])
    issues = audit_note(note, SOURCE)

    assert [issue for issue in issues if issue.layer == "安全"] == []


def test_owner_with_spaces_still_matches() -> None:
    note = make_note(
        attendees=[" 王敏 ", "李哲"],
        action_items=[{"owner": " 李哲 ", "task": "给出排期", "due": ""}],
    )
    issues = audit_note(note, SOURCE)

    assert not any(
        issue.field == "action_items[0].owner" for issue in issues
    )


def test_blank_attendee_is_ignored() -> None:
    note = make_note(attendees=["王敏", "、", "李哲"])
    assert audit_note(note, SOURCE) == []


def test_does_not_mutate_input() -> None:
    note = make_note()
    before = note.model_dump()
    audit_note(note, SOURCE)
    assert note.model_dump() == before