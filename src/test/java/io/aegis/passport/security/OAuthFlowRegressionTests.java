package io.aegis.passport.security;
import io.aegis.passport.user.*;import io.aegis.passport.user.entity.User;
import io.aegis.passport.client.*;import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.session.*;import io.aegis.passport.oauth.*;
import java.net.*;import java.net.http.*;import java.time.*;import java.util.*;import java.util.regex.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import tools.jackson.databind.*;
import org.springframework.security.oauth2.server.authorization.*;
@org.springframework.boot.test.context.SpringBootTest(webEnvironment=org.springframework.boot.test.context.SpringBootTest.WebEnvironment.RANDOM_PORT)
@org.springframework.test.context.ActiveProfiles("local")
@org.springframework.test.context.TestPropertySource(properties={"spring.datasource.url=jdbc:h2:mem:oauth-flow-regression;MODE=MySQL;DB_CLOSE_DELAY=-1", "spring.jpa.hibernate.ddl-auto=create-drop", "spring.flyway.enabled=false", "passport.cache.provider=memory", "passport.frontend-url=http://localhost:8420", "passport.cors-allowed-origins=http://localhost:8420", "passport.jwt.secret=oauth-flow-test-only-secret-at-least-32-characters", "passport.bootstrap-admin.password=oauth-flow-test-only-password"})
public class OAuthFlowRegressionTests {
 @org.springframework.beans.factory.annotation.Autowired org.springframework.context.ConfigurableApplicationContext ctx;
 @org.springframework.boot.test.web.server.LocalServerPort int port;
 @org.junit.jupiter.api.BeforeEach void localOrigin(){base="http://127.0.0.1:"+port;}
 static String base;
 static final HttpClient http=HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
 static final ObjectMapper json=new ObjectMapper();static int serial;
 static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);}
 static String enc(String s){return URLEncoder.encode(s,java.nio.charset.StandardCharsets.UTF_8);}
 static HttpResponse<String> get(String url, String jwt) throws Exception {
  return get(url, jwt, null);
 }

 static HttpResponse<String> get(String url, String jwt, String session) throws Exception {
  URI local = URI.create(base);
  URI target = local.resolve(url);
  check(local.getScheme().equals(target.getScheme()) && local.getAuthority().equals(target.getAuthority()),
          "test requests must remain on the embedded server");
  var request = HttpRequest.newBuilder(target).header("Accept", target.getPath().startsWith("/api/") ? "application/json" : "text/html");
  var cookies = new StringJoiner("; ");
  if (jwt != null) cookies.add("__Host-passport-token=" + jwt);
  if (session != null) cookies.add(session);
  if (cookies.length() != 0) request.header("Cookie", cookies.toString());
  return http.send(request.GET().build(), HttpResponse.BodyHandlers.ofString());
 }

 static String location(HttpResponse<String> response) {
  return response.headers().firstValue("Location").orElseThrow(
          () -> new AssertionError("Expected redirect, got HTTP " + response.statusCode()));
 }

 static String url(String id) {
  return base + "/oauth2/authorize?response_type=code&client_id=" + id
          + "&redirect_uri=" + enc("https://callback.example.invalid/cb")
          + "&scope=openid%20profile&state=app-state-" + (++serial)
          + "&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256";
 }

 static String ticket(String redirect, String path) {
  var page = URI.create(redirect);
  check(path.equals(page.getPath()), "Expected redirect to " + path);
  return Arrays.stream(page.getRawQuery().split("&")).filter(p -> p.startsWith("token="))
          .map(p -> p.substring("token=".length())).filter(v -> v.matches("[0-9a-f]{64}"))
          .findFirst().orElseThrow(() -> new AssertionError("Missing ticket for " + path));
 }

 static String confirmation(String id, String jwt) throws Exception {
  String start = url(id);
  String token = ticket(location(get(start, jwt)), "/oauth2/account-confirm");
  return start + "&aegis_account_confirmed=1&aegis_confirm_token=" + token;
 }

 record Flow(String client, String token, JsonNode data) {}

 static Flow flow(String id, String jwt, String temp) throws Exception {
  return confirmedFlow(id, jwt, confirmation(id, jwt), temp);
 }

 static Flow confirmedFlow(String id, String jwt, String confirmation, String temp) throws Exception {
  var confirmed = get(confirmation + (temp == null ? "" : "&aegis_temp_token=" + enc(temp)), jwt);
  String handoff = location(confirmed);
  check("/oauth2/consent-redirect".equals(URI.create(handoff).getPath()), "Expected consent handoff");
  String servlet = confirmed.headers().allValues("Set-Cookie").stream()
          .map(c -> c.split(";", 2)[0]).filter(c -> c.startsWith("__Host-passport-session="))
          .findFirst().orElseThrow(() -> new AssertionError("Missing original browser session"));
  // The JWT alone cannot redeem the handoff. A failed attempt leaves it usable by the original browser.
  check(location(get(handoff, jwt)).contains("denied=1"), "missing browser session rejected");
  String token = ticket(location(get(handoff, jwt, servlet)), "/oauth2/consent");
  check(location(get(handoff, jwt, servlet)).contains("denied=1"), "consent handoff is single-use");
  var info = get(base + "/api/consent/info?token=" + token, null);
  check(info.statusCode() == 200, "opaque consent lookup returned HTTP " + info.statusCode());
  return new Flow(id, token, json.readTree(info.body()).path("data"));
 }

 static HttpResponse<String> post(Flow f,String state,boolean approve,String jwt)throws Exception{
  String body="client_id="+f.client+"&token="+enc(f.token)+"&state="+enc(state)+(approve?"&scope=openid&scope=profile":"");
  return http.send(HttpRequest.newBuilder(URI.create(base+"/oauth2/authorize")).header("Content-Type","application/x-www-form-urlencoded").header("Origin","http://localhost:8420").header("Cookie",jwt==null?"":"__Host-passport-token="+jwt).POST(HttpRequest.BodyPublishers.ofString(body)).build(),HttpResponse.BodyHandlers.ofString());
 }
 static String jwt(org.springframework.context.ConfigurableApplicationContext ctx,User u){
  var session=AuthSession.builder().id(UUID.randomUUID().toString()).user(u).deviceHash("fixture-device").deviceLabel("Fixture browser").authMethod("TEST").createdAt(Instant.now()).lastSeenAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
  ctx.getBean(AuthSessionRepository.class).saveAndFlush(session);return ctx.getBean(JwtTokenProvider.class).generate(u.getId(),u.getUsername(),session.getId());
 }
 static void codeOwner(org.springframework.context.ConfigurableApplicationContext ctx,HttpResponse<String> result,String owner){
  check(result.statusCode()==200&&result.body().contains("oauth-continue.js"),"callback navigation document: status="+result.statusCode());
  var matcher=Pattern.compile("code=([^&\" ]+)").matcher(result.body());check(matcher.find(),"authorization code returned");
  var saved=ctx.getBean(OAuth2AuthorizationService.class).findByToken(URLDecoder.decode(matcher.group(1),java.nio.charset.StandardCharsets.UTF_8),new OAuth2TokenType("code"));
  check(saved!=null&&owner.equals(saved.getPrincipalName()),"code belongs to explicitly selected account");
 }
 @org.junit.jupiter.api.Test void authorizationFlowsRetainIdentityStateAndContinuation() throws Exception {
   var script=get(base+"/oauth-continue.js",null);
   check(script.statusCode()==200 && script.body().contains("window.location.replace(link.href)"), "anonymous browser can load callback navigation script");
   var users=ctx.getBean(UserRepository.class);var clients=ctx.getBean(OAuthClientRepository.class);var temps=ctx.getBean(TempAuthTokenService.class);
   User a=users.saveAndFlush(User.builder().username("audit-main-a").password("unused").build());
   User b=users.saveAndFlush(User.builder().username("audit-switched-b").password("unused").build());
   String jwtA=jwt(ctx,a);
   var principalB = new PassportUserPrincipal(b, Set.of(), Set.of());

   for(String id:List.of("audit-normal","audit-switch","audit-other","audit-revoke","audit-no-main","audit-deny","audit-parallel","audit-reselect"))clients.saveAndFlush(OAuthClient.builder().clientId(id).clientName(id).clientSecret(ctx.getBean(PasswordEncoder.class).encode("fixture-secret")).redirectUris("https://callback.example.invalid/cb").build());
   var anonymous=get(url("audit-normal"),null);
   check(anonymous.statusCode()==302 && location(anonymous).contains("redirect="), "anonymous login retains OAuth continuation");
   var normal=flow("audit-normal",jwtA,null);
   check(normal.data.path("accountConfirmToken").asString("").length()>40,"consent screen offers correct confirmation token type");
   var swappedInfo=get(base+"/api/account-confirm/info?token="+normal.data.path("accountConfirmToken").asString("")+"&tempToken="+temps.create("audit-normal",principalB),null);
   var swapped=json.readTree(swappedInfo.body()).path("data");check(swappedInfo.statusCode()==200&&swapped.path("currentUser").path("username").asString("").equals(b.getUsername()),"consent-screen switch renders selected account");
   check(swapped.path("authorizeUrl").asString("").contains("code_challenge=")&&swapped.path("authorizeUrl").asString("").contains("state=app-state-"),"switch retains original PKCE and client state");
   check(post(normal,"wrong-state",true,jwtA).statusCode()==400,"mismatched consent state rejected");
   codeOwner(ctx,post(normal,normal.data.path("state").asString(""),true,null),a.getUsername());
   check(post(normal,normal.data.path("state").asString(""),true,jwtA).statusCode()==400,"used consent cannot replay");
   var silent=get(confirmation("audit-normal",jwtA),jwtA);check(silent.statusCode()==302&&location(silent).contains("code="),"previously approved login returns directly to client");
   var denied=flow("audit-deny",jwtA,null);var denial=post(denied,denied.data.path("state").asString(""),false,null);check(denial.body().contains("error=access_denied")&&denial.body().contains("state=app-state-"),"refusal returns original client state");
   String switchConfirmation = confirmation("audit-switch", jwtA);
   var restricted=clients.findByClientId("audit-switch").orElseThrow();restricted.setDeniedUsers(a.getId().toString());clients.saveAndFlush(restricted);
   var switched=confirmedFlow("audit-switch",jwtA,switchConfirmation,temps.create("audit-switch",principalB));
   check(switched.data.path("currentUser").path("username").asString("").equals(b.getUsername()),"main-account ACL and cookie cannot replace switched identity");
   codeOwner(ctx,post(switched,switched.data.path("state").asString(""),true,jwtA),b.getUsername());
   var profile=get(base+"/api/user/profile",jwtA);check(json.readTree(profile.body()).path("data").path("username").asString("").equals(a.getUsername()),"temporary switch leaves main account unchanged");
   String noBrowser = confirmation("audit-no-main", jwtA);
   String isolatedSwitch = temps.create("audit-no-main", principalB);
   check(location(get(noBrowser + "&aegis_temp_token=" + isolatedSwitch, null)).contains("invalid=1"),
           "a switch token cannot replace an authenticated browser");
   var noMain = flow("audit-no-main", jwtA, temps.create("audit-no-main", principalB));
   codeOwner(ctx,post(noMain,noMain.data.path("state").asString(""),true,null),b.getUsername());
   String temp=temps.create("audit-other",principalB);check(location(get(confirmation("audit-normal",jwtA)+"&aegis_temp_token="+temp,jwtA)).contains("invalid=1"),"wrong-client switch fails instead of falling back");
   check(location(get(confirmation("audit-normal",jwtA)+"&aegis_temp_token=expired-fixture",jwtA)).contains("invalid=1"),"expired switch fails instead of using main account");
   var mismatch=get(base+"/api/account-confirm/info?token="+normal.data.path("accountConfirmToken").asString("")+"&tempToken="+temps.create("audit-other",principalB),null);check(mismatch.statusCode()==401,"confirmation rejects another client's switch token");
   var firstSelection = flow("audit-reselect", jwtA, temps.create("audit-reselect", principalB));
   String restart = firstSelection.data.path("accountConfirmToken").asString("");
   var restartInfo = get(base + "/api/account-confirm/info?token=" + restart, null);
   var restartData = json.readTree(restartInfo.body()).path("data");
   String restartUrl = restartData.path("authorizeUrl").asString("");
   check(restartData.path("currentUser").path("username").asString("").equals(a.getUsername()),
           "reselection offers the original browser owner");
   check(!restartUrl.contains("aegis_") && restartUrl.contains("code_challenge=")
           && restartUrl.contains("state=app-state-"), "reselection keeps client data and drops used markers");
   var lastSelection = confirmedFlow("audit-reselect", jwtA,
           restartUrl + "&aegis_account_confirmed=1&aegis_confirm_token=" + restart, null);
   codeOwner(ctx, post(lastSelection, lastSelection.data.path("state").asString(""), true, jwtA), a.getUsername());
   var accountChanged = confirmation("audit-normal", jwtA);
   check(location(get(accountChanged, jwt(ctx,b))).contains("invalid=1"),
           "account changed in another tab cannot silently confirm a different identity");
   var altered = confirmation("audit-normal", jwtA).replace("state=app-state-", "state=changed-");
   check(location(get(altered, jwtA)).contains("invalid=1"), "confirmed parameters cannot be changed");
   check(location(get(url("audit-normal") + "&aegis_account_confirmed=1", jwtA)).contains("invalid=1"),
           "a client-supplied flag cannot replace the confirmation ticket");
   var revoke=flow("audit-revoke",jwtA,null);var rc=clients.findByClientId("audit-revoke").orElseThrow();rc.setEnabled(false);clients.saveAndFlush(rc);check(post(revoke,revoke.data.path("state").asString(""),true,jwtA).statusCode()==403,"application revoked after page load cannot authorize");
   var parallelA=flow("audit-parallel",jwtA,null);var parallelB=flow("audit-parallel",jwtA,temps.create("audit-parallel",principalB));
   codeOwner(ctx,post(parallelA,parallelA.data.path("state").asString(""),true,jwtA),a.getUsername());codeOwner(ctx,post(parallelB,parallelB.data.path("state").asString(""),true,jwtA),b.getUsername());

 }
}
