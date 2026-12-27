package io.axiam.sdk

import io.axiam.sdk.opaque.OpaqueEnrollment
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test

class OpaqueConversionTest {
    @Test
    @DisplayName("§23: an enrolment converts to the type the management requests carry")
    fun anEnrolmentConvertsToTheManagementModel() {
        val model: io.axiam.sdk.management.models.OpaqueEnrollment =
            OpaqueEnrollment("session", "0a1b").toManagementModel()

        assertEquals("session", model.opaqueSession)
        assertEquals("0a1b", model.registrationRecord)
    }
}
