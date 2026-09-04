"""Tests for query result validation and tuple unpacking."""

import pytest

from queries.asrep_roast import ASRepRoastQuery
from queries.constrained_delegation import ConstrainedDelegationQuery
from queries.rbcd import RBCDQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from utils.findings import FindingSink
from utils.formatting import reset_active_query, set_active_query


class TestQueryResultValidation:
    """Test suite for query result validation and error handling."""

    def test_asrep_roast_with_valid_results(self, mock_neo4j_connection, capsys):
        """Test ASRepRoastQuery with valid results."""
        mock_neo4j_connection.run_query.return_value = [
            ["USER1", True, False],
            ["USER2", False, True],
        ]

        query = ASRepRoastQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        assert "USER1" in captured.out
        assert "USER2" in captured.out

    def test_asrep_roast_with_malformed_results(self, mock_neo4j_connection, capsys):
        """Test ASRepRoastQuery gracefully handles malformed results."""
        mock_neo4j_connection.run_query.return_value = [
            ["INCOMPLETE"],  # Too few columns
            None,  # Null result
            ["VALID", True, False],
        ]

        query = ASRepRoastQuery(connection=mock_neo4j_connection)
        # Should not raise exception
        query.execute()

        captured = capsys.readouterr()
        # Should process valid row
        assert "VALID" in captured.out

    def test_unconstrained_delegation_with_valid_results(self, mock_neo4j_connection, capsys):
        """Test UnconstrainedDelegationQuery with valid results."""
        mock_neo4j_connection.run_query.side_effect = [
            [  # User results
                ["USER1", True, True, False],
                ["USER2", False, False, True],
            ],
            [  # DC results
                ["DC1", True, False, "Windows 2019", False],
            ],
            [],  # non-DC computer results
            [],  # wave F: CoerceToTGT section
        ]

        query = UnconstrainedDelegationQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        assert "USER1" in captured.out
        assert "DC1" in captured.out

    def test_unconstrained_delegation_with_null_values(self, mock_neo4j_connection, capsys):
        """A NULL ``name`` is unrenderable; a NULL ``enabled`` is not.

        ``enabled`` is a genuine tri-state — three live users
        (``NETWORK SERVICE@{GHOST,PHANTOM,WRAITH}.CORP``) carry NULL, and
        ``utils.formatting.status_label`` exists to render exactly that third
        state. The renderer used to return early on ``enabled is None``, which
        threw away an unconstrained-delegation finding (a critical AD
        misconfiguration) while ``process_rows`` still counted the row, so the
        per-query count and the report disagreed. This test previously asserted
        only that the valid row survived, which the bug also satisfied.
        """
        sink = FindingSink()
        mock_neo4j_connection.run_query.side_effect = [
            [
                [None, True, False, False],  # null name -> not renderable
                ["USER1", None, False, True],  # null enabled -> still a finding
                ["USER2", True, False, False],  # valid
            ],
            [],  # no DC results
            [],  # no non-DC computer results
            [],  # wave F: CoerceToTGT section
        ]

        query = UnconstrainedDelegationQuery(connection=mock_neo4j_connection, sink=sink)
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)

        captured = capsys.readouterr()
        assert "USER1" in captured.out
        assert "USER2" in captured.out
        assert [f.source for f in sink.all()] == ["USER1", "USER2"]
        # The row's own tri-state, not an assertion the data does not support.
        assert sink.all()[0].extra["enabled"] is None
        assert sink.all()[0].extra["status"] == "unknown"
        assert sink.all()[0].flags == ("OWNED",)

    def test_unconstrained_delegation_null_enabled_computer_is_still_reported(
        self, mock_neo4j_connection, capsys
    ):
        """The same tri-state at the second render site (DC and non-DC rows).

        ``extra["enabled"]`` used to be ``bool(enabled)``, so a domain
        controller whose ``enabled`` the collector never returned was written
        into report.json / findings.csv / md / txt / html as
        ``"enabled": false``. An analyst filtering ``extra.enabled == true`` —
        or simply reading "disabled" — then dropped a live
        unconstrained-delegation finding *on a DC*. NULL is recorded as NULL.
        """
        sink = FindingSink()
        mock_neo4j_connection.run_query.side_effect = [
            [],
            [["DC1.CORP", None, "Windows Server 2019", False]],
            [[None, True, "Windows 10", False]],  # null name -> not renderable
            [],  # wave F: CoerceToTGT section
        ]

        query = UnconstrainedDelegationQuery(connection=mock_neo4j_connection, sink=sink)
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)

        assert [f.source for f in sink.all()] == ["DC1.CORP"]
        assert sink.all()[0].extra["enabled"] is None
        assert sink.all()[0].extra["status"] == "unknown"
        assert "DC1.CORP" in capsys.readouterr().out

    @pytest.mark.parametrize(
        ("enabled", "status"),
        [(True, "enabled"), (False, "disabled"), (None, "unknown")],
        ids=["true", "false", "null"],
    )
    def test_unconstrained_delegation_records_the_enabled_tri_state_verbatim(
        self, mock_neo4j_connection, capsys, enabled, status
    ):
        """Both render sites carry ``enabled`` through unflattened.

        ``status_label(None)`` returns ``"group"`` — correct for
        ``domain_admins``'s recursive expansion, where a member can be a nested
        Group, and impossible here: both statements match ``:User`` /
        ``:Computer`` only. A NULL-``enabled`` row therefore used to print
        ``[+] Unconstrained user (group)`` and record ``status == "group"`` on
        the exact tri-state this batch exists to expose.
        """
        sink = FindingSink()
        mock_neo4j_connection.run_query.side_effect = [
            [["USER1", enabled, False, False]],
            [["DC1.CORP", enabled, "Windows Server 2019", False]],
            [],
            [],  # wave F: CoerceToTGT section
        ]

        query = UnconstrainedDelegationQuery(connection=mock_neo4j_connection, sink=sink)
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)

        assert [(f.extra["enabled"], f.extra["status"]) for f in sink.all()] == [
            (enabled, status),
            (enabled, status),
        ]
        out = capsys.readouterr().out
        assert f"Unconstrained user ({status})" in out
        assert f"Unconstrained computer ({status})" in out
        assert "(group)" not in out

    @pytest.mark.parametrize(
        ("admincount", "flagged"),
        [(True, True), (1, True), (False, False), (0, False), (None, False)],
        ids=["true", "int-1", "false", "int-0", "null"],
    )
    def test_unconstrained_user_admincount_badge_accepts_an_int(
        self, mock_neo4j_connection, admincount, flagged
    ):
        """``admincount is True`` dropped the badge for a collector storing 1.

        Every other flag column in the batch (``hasspn``, ``dontreqpreauth``,
        ``unconstraineddelegation``, ``owned`` in ``domain_admins._render``) is
        read truthily; this one site tested identity, so an ``admincount`` of
        ``1`` silently lost its ``AdminCount`` badge. NULL / 0 / False still
        earn no badge.
        """
        sink = FindingSink()
        mock_neo4j_connection.run_query.side_effect = [
            [["USER1", True, admincount, False]],
            [],
            [],
            [],  # wave F: CoerceToTGT section
        ]

        query = UnconstrainedDelegationQuery(connection=mock_neo4j_connection, sink=sink)
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)

        assert [f.flags for f in sink.all()] == [("AdminCount",) if flagged else ()]

    def test_constrained_delegation_result_unpacking(self, mock_neo4j_connection, capsys):
        """Test ConstrainedDelegationQuery unpacks results correctly."""
        mock_neo4j_connection.run_query.side_effect = [
            [
                ["USER1", True, True, "SERVICE1", False, False],
                ["USER2", False, False, "SERVICE2", True, True],
            ],
            [],
        ]

        query = ConstrainedDelegationQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        assert "USER1" in captured.out
        assert "SERVICE1" in captured.out

    def test_constrained_delegation_with_incomplete_rows(self, mock_neo4j_connection, capsys):
        """Test ConstrainedDelegationQuery handles incomplete rows."""
        mock_neo4j_connection.run_query.side_effect = [
            [
                ["USER1"],  # Only 1 column, needs 6
                ["USER2", True, False, "SVC", False],  # Only 5 columns, needs 6
                ["USER3", True, False, "SVC", False, False],  # Valid
            ],
            [],
        ]

        query = ConstrainedDelegationQuery(connection=mock_neo4j_connection)
        # Should not crash
        query.execute()

        captured = capsys.readouterr()
        # Should only process valid row
        assert "USER3" in captured.out

    def test_rbcd_with_valid_results(self, mock_neo4j_connection, capsys):
        """Test RBCDQuery with valid results."""
        mock_neo4j_connection.run_query.side_effect = [
            [
                ["MACHINE1", "MACHINE2", False, True, "S-1-5-21-1-1", "S-1-5-21-1-2"],
                ["USER1", "ADMIN_GROUP", True, False, "S-1-5-21-1-3", "S-1-5-21-1-4"],
            ],
            [],  # Can configure results
        ]

        query = RBCDQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        assert "MACHINE1" in captured.out
        assert "MACHINE2" in captured.out

    def test_rbcd_with_incomplete_results(self, mock_neo4j_connection, capsys):
        """Test RBCDQuery handles incomplete results."""
        mock_neo4j_connection.run_query.side_effect = [
            [
                ["INCOMPLETE"],  # Only 1 element, needs 6
                ["M1", "M2", False],  # Only 3 elements, needs 6
                ["M3", "M4", False, True, "S-1-5-21-1-5", "S-1-5-21-1-6"],  # Valid
            ],
            [],
        ]

        query = RBCDQuery(connection=mock_neo4j_connection)
        # Should not crash
        query.execute()

        captured = capsys.readouterr()
        # Should only process valid row
        assert "M3" in captured.out

    def test_rbcd_can_configure_with_valid_results(self, mock_neo4j_connection, capsys):
        """Test RBCD can configure functionality."""
        mock_neo4j_connection.run_query.side_effect = [
            [],  # No abuse results
            [
                [
                    "ADMIN_USER",
                    "TARGET_COMP",
                    False,
                    True,
                    "GenericAll",
                    "S-1-1",
                    "S-1-2",
                    0,
                    1,
                    "S-1-1",
                    "S-1-2",
                ],
                [
                    "SERVICE_ACCT",
                    "CRITICAL_SYS",
                    True,
                    False,
                    "WriteDacl",
                    "S-1-3",
                    "S-1-4",
                    0,
                    1,
                    "S-1-3",
                    "S-1-4",
                ],
            ],
        ]

        query = RBCDQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        assert "ADMIN_USER" in captured.out
        assert "GenericAll" in captured.out


class TestTupleUnpackingEdgeCases:
    """Test edge cases in tuple unpacking and validation."""

    def test_empty_results_list(self, mock_neo4j_connection, capsys):
        """Test queries handle empty result lists gracefully."""
        mock_neo4j_connection.run_query.return_value = []

        query = ASRepRoastQuery(connection=mock_neo4j_connection)
        query.execute()

        captured = capsys.readouterr()
        # Should print "No entries found" for each query section
        assert "No entries found" in captured.out

    def test_none_in_result_list(self, mock_neo4j_connection, capsys):
        """Test queries handle None values in results."""
        mock_neo4j_connection.run_query.return_value = [None, ["USER1", True, False]]

        query = ASRepRoastQuery(connection=mock_neo4j_connection)
        # Should not crash despite None in list
        query.execute()

        captured = capsys.readouterr()
        assert "USER1" in captured.out

    def test_empty_tuple_in_results(self, mock_neo4j_connection, capsys):
        """Test queries handle empty tuples in results."""
        mock_neo4j_connection.run_query.return_value = [(), ["USER1", True, False]]

        query = ASRepRoastQuery(connection=mock_neo4j_connection)
        # Should skip empty tuple and process valid row
        query.execute()

        captured = capsys.readouterr()
        assert "USER1" in captured.out
