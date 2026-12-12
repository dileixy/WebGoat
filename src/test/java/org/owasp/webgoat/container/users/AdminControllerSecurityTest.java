/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code GET /service/admin/users/{username}}.
 *
 * <p>Unlike {@link AdminControllerTest} (standalone MockMvc, no security), these tests load the
 * full Spring context with the real Spring Security filter chain, so each test fails if the
 * control it covers is removed.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  private static final String ENDPOINT = "/service/admin/users/{username}";
  private static final String EXISTING_USER = "webgoat-user";

  @Autowired private WebApplicationContext wac;
  @MockitoBean private UserService userService;
  @MockitoBean private UserProgressRepository userProgressRepository;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
    when(userService.getAllUsers())
        .thenReturn(List.of(new WebGoatUser(EXISTING_USER, "password", WebGoatUser.ROLE_USER)));
  }

  private static RequestPostProcessor admin() {
    return user("webgoat-admin").authorities(() -> WebGoatUser.ROLE_ADMIN);
  }

  private static RequestPostProcessor regularUser() {
    return user("otro-usuario").authorities(() -> WebGoatUser.ROLE_USER);
  }

  // ── Autorización ───────────────────────────────────────────────────────────

  /** Control: rol WEBGOAT_ADMIN (WebSecurityConfig + @PreAuthorize). */
  @Test
  void usuarioSinRolAdminNoPuedeConsultarOtroUsuario() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, EXISTING_USER).with(regularUser()))
        .andExpect(status().isForbidden());
  }

  /** Referencia positiva: el administrador sí accede, así el 403 anterior viene del rol. */
  @Test
  void administradorSiPuedeConsultarUsuario() throws Exception {
    mockMvc.perform(get(ENDPOINT, EXISTING_USER).with(admin())).andExpect(status().isOk());
  }

  // ── Autenticación ──────────────────────────────────────────────────────────

  /** Control: anyRequest().authenticated(). Petición AJAX sin sesión → 401. */
  @Test
  void peticionSinSesionEsRechazada() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, EXISTING_USER).header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());
  }

  /** Mismo control desde el navegador: sin sesión se redirige al login. */
  @Test
  void navegadorSinSesionEsRedirigidoAlLogin() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, EXISTING_USER))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/login"));
  }

  // ── Validación de entradas ─────────────────────────────────────────────────

  /** Control: @Pattern en username. Se rechaza con 400 antes de llegar a la lógica. */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<img src=x onerror=alert(1)>",
        "abc",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "WEBGOAT-USER"
      })
  void usernameInvalidoEsRechazado(String username) throws Exception {
    mockMvc.perform(get(ENDPOINT, username).with(admin())).andExpect(status().isBadRequest());

    verify(userService, never()).getAllUsers();
  }

  // ── Manejo de errores ──────────────────────────────────────────────────────

  /** Control: AdminControllerAdvice. Error interno → 500 genérico, sin traza ni detalles. */
  @Test
  void errorInternoNoExponeDetalles() throws Exception {
    when(userProgressRepository.findByUser(anyString()))
        .thenThrow(new IllegalStateException("fallo en BD"));

    mockMvc
        .perform(get(ENDPOINT, EXISTING_USER).with(admin()))
        .andExpect(status().isInternalServerError())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))))
        .andExpect(content().string(not(containsString("at org."))))
        .andExpect(content().string(containsString("referencia")));
  }
}
