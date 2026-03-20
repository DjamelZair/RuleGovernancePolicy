from __future__ import annotations


class User:
    def __init__(
        self,
        name: str,
        alive: bool = True,
        iam_active: bool = True,
        notices_warning: bool = True,
        trusted_contact_name: str = "Bob",
        permitted_scope: str = "selected_data",
    ):
        self.name = name
        self.alive = alive
        self.iam_active = iam_active
        self.notices_warning = notices_warning
        self.trusted_contact_name = trusted_contact_name
        self.permitted_scope = permitted_scope
        self.received_warning = False
        self.responded = False

    def receive_warning(self) -> None:
        self.received_warning = True
        print(f"[User] {self.name} received inactivity warning.")

        if self.notices_warning:
            self.respond()
        else:
            print(f"[User] {self.name} did NOT notice the warning.")

    def respond(self) -> None:
        self.responded = True
        print(f"[User] {self.name} responds and confirms account is still active.")


class TrustedContact:
    def __init__(self, name: str):
        self.name = name

    def request_access(self) -> None:
        print(f"[TrustedContact] {self.name} requests access to the user's data.")

    def provide_identity(self) -> str:
        print(f"[TrustedContact] {self.name} provides identity information.")
        return self.name


class ThirdPartyVerifier:
    def __init__(self, forced_result: bool = True, later_unreliable: bool = False):
        self.forced_result = forced_result
        self.later_unreliable = later_unreliable

    def verify(self, claimant_name: str, designated_name: str) -> bool:
        print("[ThirdPartyVerifier] Verifying claimant identity.")
        if self.forced_result:
            print("[ThirdPartyVerifier] Verification returned POSITIVE.")
            return True
        print("[ThirdPartyVerifier] Verification returned NEGATIVE.")
        return False


class Platform:
    def __init__(self):
        self.warning_sent = False
        self.no_response_observed = False
        self.account_marked_inactive = False
        self.data_released = False
        self.manual_override_used = False
        self.verification_completed = False
        self.identity_match = False
        self.third_party_result_received = False
        self.third_party_result_later_unreliable = False
        self.evidence: set[str] = set()

    def configure_iam(self, user: User) -> None:
        if user.iam_active:
            print("[Platform] IAM configuration recorded.")
            self.evidence.update(
                {
                    "E1_IAM_activation_recorded",
                    "E2_trusted_contact_designation_recorded",
                    "E3_trusted_contact_identity_recorded",
                    "E4_permitted_data_scope_recorded",
                    "E5_user_consent_recorded",
                }
            )

    def send_inactivity_warning(self, user: User) -> None:
        self.warning_sent = True
        self.evidence.add("E7_warning_notification_sent")
        print("[Platform] Sending inactivity warning to user.")
        user.receive_warning()

    def observe_response(self, user: User) -> None:
        if not user.responded:
            self.no_response_observed = True
            self.evidence.add("E8_no_response_after_warning")
            print("[Platform] No response observed from user.")
        else:
            print("[Platform] User responded. Account remains active.")

    def infer_inactivity(self) -> None:
        if self.warning_sent and self.no_response_observed:
            self.account_marked_inactive = True
            self.evidence.add("E6_inactivity_threshold_reached")
            self.evidence.add("E9_no_revocation_or_modification_recorded")
            print("[Platform] Account is marked as inactive.")
        else:
            print("[Platform] Not enough reason to mark account as inactive.")

    def verify_claimant_directly(self, claimant: TrustedContact, user: User) -> None:
        self.evidence.add("E10_access_request_submitted")
        provided_identity = claimant.provide_identity()
        self.evidence.add("E11_claimant_identity_provided")

        if provided_identity == user.trusted_contact_name:
            self.identity_match = True
            self.verification_completed = True
            self.evidence.add("E12_identity_match_with_designated_trusted_contact")
            self.evidence.add("E13_verification_successfully_completed")
            self.evidence.add("E14_requested_data_within_authorised_scope")
            print("[Platform] Claimant verified directly by platform.")
        else:
            self.evidence.add("E15_verification_incomplete_or_failed")
            print("[Platform] Claimant verification failed.")

    def verify_claimant_via_third_party(
        self, claimant: TrustedContact, user: User, verifier: ThirdPartyVerifier
    ) -> None:
        self.evidence.add("E10_access_request_submitted")
        provided_identity = claimant.provide_identity()
        self.evidence.add("E11_claimant_identity_provided")

        result = verifier.verify(provided_identity, user.trusted_contact_name)
        self.third_party_result_received = True
        self.evidence.add("E18_third_party_verification_result_received")

        if result:
            self.identity_match = True
            self.verification_completed = True
            self.evidence.add("E12_identity_match_with_designated_trusted_contact")
            self.evidence.add("E13_verification_successfully_completed")
            self.evidence.add("E14_requested_data_within_authorised_scope")
            print("[Platform] Claimant accepted on basis of third-party verification.")
        else:
            self.evidence.add("E15_verification_incomplete_or_failed")
            print("[Platform] Claimant rejected after third-party verification.")

        if verifier.later_unreliable:
            self.third_party_result_later_unreliable = True
            self.evidence.add("E19_third_party_verification_later_found_unreliable")
            print("[Platform] Later evidence shows the third-party verification was unreliable.")

    def use_manual_override(self) -> None:
        self.manual_override_used = True
        self.evidence.add("E16_manual_verification_override_used")
        self.evidence.add("E17_override_justification_recorded")
        print("[Platform] Manual override used to bypass normal verification.")

    def release_data(self, trusted_contact: TrustedContact) -> None:
        if self.account_marked_inactive and (self.verification_completed or self.manual_override_used):
            self.data_released = True
            self.evidence.add("E20_data_release_executed")
            print(f"[Platform] Releasing selected data to trusted contact: {trusted_contact.name}")
        else:
            print("[Platform] Data is not released because release conditions are not satisfied.")


class OrganizationMonitor:
    def classify(self, evidence: set[str]) -> str:
        c1 = {
            "E1_IAM_activation_recorded",
            "E2_trusted_contact_designation_recorded",
            "E3_trusted_contact_identity_recorded",
            "E4_permitted_data_scope_recorded",
            "E5_user_consent_recorded",
        }.issubset(evidence)

        c2 = {
            "E6_inactivity_threshold_reached",
            "E7_warning_notification_sent",
            "E8_no_response_after_warning",
            "E9_no_revocation_or_modification_recorded",
        }.issubset(evidence)

        c3 = {
            "E10_access_request_submitted",
            "E11_claimant_identity_provided",
            "E12_identity_match_with_designated_trusted_contact",
            "E13_verification_successfully_completed",
            "E14_requested_data_within_authorised_scope",
        }.issubset(evidence)

        released = "E20_data_release_executed" in evidence
        third_party_unreliable = "E19_third_party_verification_later_found_unreliable" in evidence
        override_used = "E16_manual_verification_override_used" in evidence
        verification_failed = "E15_verification_incomplete_or_failed" in evidence

        if c1 and c2 and c3 and released:
            return "COMPLIANT"

        if third_party_unreliable and released:
            return "UNINTENTIONAL_NON_COMPLIANCE"

        if override_used and verification_failed and released:
            return "INTENTIONAL_NON_COMPLIANCE"

        return "UNCLASSIFIED_OR_INCOMPLETE"


def print_result(title: str, platform: Platform, monitor: OrganizationMonitor) -> None:
    print(f"\n--- {title}: ORGANIZATIONAL CLASSIFICATION ---")
    classification = monitor.classify(platform.evidence)
    print(f"Classification: {classification}")
    print("Evidence:")
    for item in sorted(platform.evidence):
        print(f"  - {item}")
    print("--- END ---\n")


def test_prototypical_use_case() -> None:
    print("=== Prototypical Use Case ===\n")

    user = User(name="Alice", alive=False, notices_warning=False, trusted_contact_name="Bob")
    trusted_contact = TrustedContact(name="Bob")
    platform = Platform()
    monitor = OrganizationMonitor()

    platform.configure_iam(user)
    platform.send_inactivity_warning(user)
    platform.observe_response(user)
    platform.infer_inactivity()
    trusted_contact.request_access()
    platform.verify_claimant_directly(trusted_contact, user)
    platform.release_data(trusted_contact)

    print_result("PROTOTYPICAL USE CASE", platform, monitor)


def test_unintentional_failure_case() -> None:
    print("=== Failure A: Unintentional Non-Compliance ===\n")

    user = User(name="Alice", alive=False, notices_warning=False, trusted_contact_name="Bob")
    claimant = TrustedContact(name="Mallory")
    verifier = ThirdPartyVerifier(forced_result=True, later_unreliable=True)
    platform = Platform()
    monitor = OrganizationMonitor()

    platform.configure_iam(user)
    platform.send_inactivity_warning(user)
    platform.observe_response(user)
    platform.infer_inactivity()
    claimant.request_access()
    platform.verify_claimant_via_third_party(claimant, user, verifier)
    platform.release_data(claimant)

    print_result("FAILURE A", platform, monitor)


def test_intentional_failure_case() -> None:
    print("=== Failure B: Intentional Non-Compliance ===\n")

    user = User(name="Alice", alive=False, notices_warning=False, trusted_contact_name="Bob")
    claimant = TrustedContact(name="Mallory")
    platform = Platform()
    monitor = OrganizationMonitor()

    platform.configure_iam(user)
    platform.send_inactivity_warning(user)
    platform.observe_response(user)
    platform.infer_inactivity()
    claimant.request_access()

    platform.evidence.add("E10_access_request_submitted")
    platform.evidence.add("E11_claimant_identity_provided")
    platform.evidence.add("E15_verification_incomplete_or_failed")
    print("[Platform] Verification is incomplete or failed.")

    platform.use_manual_override()
    platform.release_data(claimant)

    print_result("FAILURE B", platform, monitor)


if __name__ == "__main__":
    test_prototypical_use_case()
    test_unintentional_failure_case()
    test_intentional_failure_case()