package ro.dmdsecurity;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.*;
import org.bukkit.event.player.*;
import org.bukkit.event.block.*;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.sql.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;

public final class DMDSecurity extends JavaPlugin implements Listener {
    private Connection db;
    private final Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final Set<UUID> checking = ConcurrentHashMap.newKeySet();
    private final Map<UUID,Integer> attempts = new ConcurrentHashMap<>();
    private final Map<UUID,Long> movementReminderCooldown = new ConcurrentHashMap<>();
    private final Map<String,Long> registrationCooldown = new ConcurrentHashMap<>();
    private final Map<String,CacheEntry> vpnCache = new ConcurrentHashMap<>();
    private final Map<UUID,BukkitTask> loginTimers = new ConcurrentHashMap<>();
    private HttpClient http;

    @Override public void onEnable() {
        saveDefaultConfig();
        try {
            if (getConfig().getBoolean("storage.mysql.enabled", false)) {
                Class.forName("com.mysql.cj.jdbc.Driver");
                db = DriverManager.getConnection(getConfig().getString("storage.mysql.url"), getConfig().getString("storage.mysql.username"), getConfig().getString("storage.mysql.password"));
            } else {
                Class.forName("org.sqlite.JDBC");
                db = DriverManager.getConnection("jdbc:sqlite:" + getDataFolder().toPath().resolve("accounts.db"));
            }
            try (Statement st = db.createStatement()) {
                st.executeUpdate("CREATE TABLE IF NOT EXISTS accounts (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16) NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, iterations INTEGER NOT NULL, ip VARCHAR(64) NOT NULL, created BIGINT NOT NULL)");
            }
        } catch (Exception e) { getLogger().severe("Database startup failed: " + e.getMessage()); getServer().getPluginManager().disablePlugin(this); return; }
        http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(getConfig().getLong("settings.ip-intelligence.timeout-millis",3000))).followRedirects(HttpClient.Redirect.NORMAL).build();
        Bukkit.getPluginManager().registerEvents(this,this);
        Objects.requireNonNull(getCommand("register")).setExecutor(this);
        Objects.requireNonNull(getCommand("login")).setExecutor(this);
        Objects.requireNonNull(getCommand("dmdsecurity")).setExecutor(this);
        Objects.requireNonNull(getCommand("rpc")).setExecutor(this);
        Objects.requireNonNull(getCommand("changepassword")).setExecutor(this);
        getLogger().info("Hunter Network Security enabled. Account, IP intelligence and admin security loaded.");
    }
    @Override public void onDisable() {
        loginTimers.values().forEach(BukkitTask::cancel);
        try { if (db != null && !db.isClosed()) db.close(); } catch (SQLException ignored) {}
    }
    private String msg(String key) { return color(getConfig().getString("messages.prefix","") + getConfig().getString("messages."+key,key)); }
    private String color(String s) { return ChatColor.translateAlternateColorCodes('&',s); }
    private void tell(CommandSender p,String key) { p.sendMessage(msg(key)); }
    private String ip(Player p) { return p.getAddress()==null ? "unknown" : p.getAddress().getAddress().getHostAddress(); }
    private boolean hasBypass(Player p,String type) {
        if (p.hasPermission(getConfig().getString("settings.bypass.permissions."+type,"dmdsecurity.bypass."+type))) return true;
        String id=p.getUniqueId().toString();
        if (getConfig().getStringList("settings.bypass.uuids").stream().anyMatch(x->x.equalsIgnoreCase(id))) return true;
        if (getConfig().getStringList("settings.bypass.names").stream().anyMatch(x->x.equalsIgnoreCase(p.getName()))) return true;
        String address=ip(p);
        return getConfig().getStringList("settings.bypass.ips").stream().anyMatch(c->cidrContains(c,address));
    }
    private boolean cidrContains(String cidr,String address) {
        try {
            String[] parts=cidr.split("/",2); byte[] net=InetAddress.getByName(parts[0]).getAddress(), test=InetAddress.getByName(address).getAddress();
            if(net.length!=test.length)return false;
            int bits=parts.length==2?Integer.parseInt(parts[1]):net.length*8;
            if(bits<0||bits>net.length*8)return false;
            for(int i=0;i<bits;i++){int mask=1<<(7-i%8);if((net[i/8]&mask)!=(test[i/8]&mask))return false;}
            return true;
        } catch(Exception e){return false;}
    }
    private boolean accountExists(UUID id) {
        try(PreparedStatement ps=db.prepareStatement("SELECT 1 FROM accounts WHERE uuid=?")){ps.setString(1,id.toString());try(ResultSet rs=ps.executeQuery()){return rs.next();}}
        catch(SQLException e){getLogger().warning("Account lookup failed: "+e.getMessage());return false;}
    }
    private int accountsForIp(String address) {
        try(PreparedStatement ps=db.prepareStatement("SELECT COUNT(*) FROM accounts WHERE ip=?")){ps.setString(1,address);try(ResultSet rs=ps.executeQuery()){return rs.next()?rs.getInt(1):0;}}
        catch(SQLException e){getLogger().warning("IP account count failed: "+e.getMessage());return Integer.MAX_VALUE;}
    }
    private boolean verify(UUID id,String password) {
        try(PreparedStatement ps=db.prepareStatement("SELECT salt,hash,iterations FROM accounts WHERE uuid=?")) {
            ps.setString(1,id.toString());try(ResultSet rs=ps.executeQuery()){if(!rs.next())return false;
                byte[] salt=Base64.getDecoder().decode(rs.getString(1)), expected=Base64.getDecoder().decode(rs.getString(2));
                return MessageDigest.isEqual(expected,derive(password,salt,rs.getInt(3)));
            }
        } catch(Exception e){getLogger().warning("Password verification failed: "+e.getMessage());return false;}
    }
    private byte[] derive(String password,byte[] salt,int iterations) throws GeneralSecurityException {
        var spec=new javax.crypto.spec.PBEKeySpec(password.toCharArray(),salt,iterations,256);
        try{return javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}
        finally{spec.clearPassword();}
    }
    private boolean register(Player p,String password) {
        try {
            int iterations=getConfig().getInt("settings.password.iterations",210000);
            byte[] salt=new byte[16]; SecureRandom.getInstanceStrong().nextBytes(salt);
            String hash=Base64.getEncoder().encodeToString(derive(password,salt,iterations));
            try(PreparedStatement ps=db.prepareStatement("INSERT INTO accounts(uuid,name,salt,hash,iterations,ip,created) VALUES(?,?,?,?,?,?,?)")) {
                ps.setString(1,p.getUniqueId().toString());ps.setString(2,p.getName());ps.setString(3,Base64.getEncoder().encodeToString(salt));ps.setString(4,hash);ps.setInt(5,iterations);ps.setString(6,ip(p));ps.setLong(7,System.currentTimeMillis());ps.executeUpdate();
            }
            return true;
        } catch(Exception e){getLogger().warning("Registration failed: "+e.getMessage());return false;}
    }
    private boolean authBypass(Player p){return hasBypass(p,"auth");}
    @EventHandler(priority=EventPriority.HIGHEST) public void onJoin(PlayerJoinEvent e) {
        Player p=e.getPlayer();
        p.sendMessage(color(getConfig().getString("messages.welcome", "&b&lHunter Network &8» &fBine ai venit pe server, &b{player}&f!").replace("{player}", p.getName())));
        // Premium UUIDs are authenticated by Mojang when the server/proxy uses secure online-mode forwarding.
        if(authBypass(p)){
            authenticated.add(p.getUniqueId());
            cancelTimer(p.getUniqueId());
            return;
        }
        authenticated.remove(p.getUniqueId());
        tell(p,"login-prompt");
        p.sendTitle(color("&b&lHunter Network"),color("&f/register <parola> <confirmare> &7| &f/login <parola>"),10,60,10);
        long seconds=getConfig().getLong("settings.login.timeout-seconds",60);
        loginTimers.put(p.getUniqueId(),Bukkit.getScheduler().runTaskLater(this,()->{if(p.isOnline()&&!authenticated.contains(p.getUniqueId()))p.kickPlayer(msg("login-timeout"));},seconds*20L));
    }
    @EventHandler public void onQuit(PlayerQuitEvent e){UUID id=e.getPlayer().getUniqueId();authenticated.remove(id);checking.remove(id);BukkitTask t=loginTimers.remove(id);if(t!=null)t.cancel();movementReminderCooldown.remove(id);}
    @EventHandler(priority=EventPriority.HIGHEST) public void onMove(PlayerMoveEvent e){
        Player p=e.getPlayer();
        if(authenticated.contains(p.getUniqueId())||authBypass(p)||e.getTo()==null)return;
        boolean moved=e.getFrom().getX()!=e.getTo().getX()||e.getFrom().getZ()!=e.getTo().getZ()||e.getFrom().getY()!=e.getTo().getY();
        if(!moved)return;
        e.setTo(e.getFrom());
        long now=System.currentTimeMillis();
        Long last=movementReminderCooldown.get(p.getUniqueId());
        if(last==null||now-last>=3000L){
            movementReminderCooldown.put(p.getUniqueId(),now);
            tell(p,"login-prompt");
            tell(p,"login-prompt");
            tell(p,"login-prompt");
        }
    }
    @EventHandler(priority=EventPriority.HIGHEST) public void onChat(AsyncPlayerChatEvent e){if(!authenticated.contains(e.getPlayer().getUniqueId())&&!authBypass(e.getPlayer())){e.setCancelled(true);e.getPlayer().sendMessage(msg("auth-required"));}}
    @EventHandler(priority=EventPriority.HIGHEST) public void onCommand(PlayerCommandPreprocessEvent e){Player p=e.getPlayer();if(!authenticated.contains(p.getUniqueId())&&!authBypass(p)){String root=e.getMessage().split(" ")[0].toLowerCase(Locale.ROOT);if(!root.equals("/login")&&!root.equals("/l")&&!root.equals("/register")&&!root.equals("/reg")){e.setCancelled(true);tell(p,"auth-required");}}}
    @EventHandler(priority=EventPriority.HIGHEST) public void onBreak(BlockBreakEvent e){if(!authenticated.contains(e.getPlayer().getUniqueId())&&!authBypass(e.getPlayer()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST) public void onPlace(BlockPlaceEvent e){if(!authenticated.contains(e.getPlayer().getUniqueId())&&!authBypass(e.getPlayer()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST) public void onDamage(EntityDamageEvent e){if(e.getEntity() instanceof Player p&&!authenticated.contains(p.getUniqueId())&&!authBypass(p))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST) public void onInteract(PlayerInteractEvent e){if(!authenticated.contains(e.getPlayer().getUniqueId())&&!authBypass(e.getPlayer()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST) public void onInventory(InventoryClickEvent e){if(e.getWhoClicked() instanceof Player p&&!authenticated.contains(p.getUniqueId())&&!authBypass(p))e.setCancelled(true);}

    @Override public boolean onCommand(CommandSender sender,Command command,String label,String[] args) {

        if(command.getName().equalsIgnoreCase("rpc")){
            if(!sender.hasPermission("dmdsecurity.reset")){tell(sender,"no-permission");return true;}
            if(args.length!=1){sender.sendMessage(color("&cUtilizare: /rpc <numele-jucatorului>"));return true;}
            String targetName=args[0];
            try(PreparedStatement ps=db.prepareStatement("DELETE FROM accounts WHERE LOWER(name)=LOWER(?)")){
                ps.setString(1,targetName);int deleted=ps.executeUpdate();
                if(deleted>0){
                    sender.sendMessage(color("&aContul lui &e"+targetName+" &aa fost resetat. La următoarea intrare va folosi /register."));
                    for(Player online:Bukkit.getOnlinePlayers())if(online.getName().equalsIgnoreCase(targetName)){
                        authenticated.remove(online.getUniqueId());cancelTimer(online.getUniqueId());
                        online.kickPlayer(color("&eContul tău a fost resetat de staff. Intră din nou și folosește /register."));
                    }
                    audit("PASSWORD_RESET",sender.getName(),targetName);notifyStaff("Resetare cont: "+targetName+" de "+sender.getName());
                }else sender.sendMessage(color("&cNu există cont pentru "+targetName+"."));
            }catch(SQLException ex){sender.sendMessage(color("&cEroare la resetare. Verifică consola."));getLogger().warning("Password reset failed: "+ex.getMessage());}
            return true;
        }
        if(command.getName().equalsIgnoreCase("changepassword")){
            if(!(sender instanceof Player p))return true;
            if(!authenticated.contains(p.getUniqueId())){tell(p,"auth-required");return true;}
            if(args.length!=2){p.sendMessage(color("&c/changepassword <parola-veche> <parola-nouă>"));return true;}
            if(!verify(p.getUniqueId(),args[0])){p.sendMessage(color("&cParola veche este incorectă."));return true;}
            int min=getConfig().getInt("settings.password.min-length",8),max=getConfig().getInt("settings.password.max-length",64);
            if(args[1].length()<min||args[1].length()>max){p.sendMessage(color("&cParola nouă trebuie să aibă între "+min+" și "+max+" caractere."));return true;}
            try{
                byte[] salt=new byte[16];new SecureRandom().nextBytes(salt);
                int iterations=getConfig().getInt("settings.password.iterations",310000);
                String hash=Base64.getEncoder().encodeToString(derive(args[1],salt,iterations));
                try(PreparedStatement ps=db.prepareStatement("UPDATE accounts SET salt=?,hash=?,iterations=?,name=? WHERE uuid=?")){
                    ps.setString(1,Base64.getEncoder().encodeToString(salt));ps.setString(2,hash);ps.setInt(3,iterations);ps.setString(4,p.getName());ps.setString(5,p.getUniqueId().toString());ps.executeUpdate();
                }
                p.sendMessage(color("&aParola a fost schimbată cu succes."));audit("PASSWORD_CHANGED",p.getName(),ip(p));
            }catch(Exception ex){p.sendMessage(color("&cNu am putut schimba parola. Contactează staff-ul."));getLogger().warning("Password change failed: "+ex.getMessage());}
            return true;
        }
        if(command.getName().equalsIgnoreCase("dmdsecurity")){if(!sender.hasPermission("dmdsecurity.admin")){tell(sender,"no-permission");return true;}if(args.length==1&&args[0].equalsIgnoreCase("reload")){reloadConfig();tell(sender,"reloaded");}else sender.sendMessage(color("&bDMD Security &7» &f/dmdsecurity reload"));return true;}
        if(!(sender instanceof Player p))return true;
        UUID id=p.getUniqueId();
        if(command.getName().equalsIgnoreCase("register")) {
            if(authenticated.contains(id)){tell(p,"already-authenticated");return true;}
            if(getConfig().getBoolean("settings.premium-bypass.enabled",true) && id.version()==4){tell(p,"premium-no-auth");return true;}
            if(args.length!=2){tell(p,"usage-register");return true;}
            if(accountExists(id)){tell(p,"already-registered");return true;}
            int min=getConfig().getInt("settings.password.min-length",6),max=getConfig().getInt("settings.password.max-length",64);
            if(args[0].length()<min||args[0].length()>max){p.sendMessage(color(msg("password-length").replace("{min}",String.valueOf(min)).replace("{max}",String.valueOf(max))));return true;}
            if(!args[0].equals(args[1])){tell(p,"password-mismatch");return true;}
            String address=ip(p);long now=System.currentTimeMillis(),cooldown=getConfig().getLong("settings.account.registration-cooldown-seconds",20)*1000L;
            Long last=registrationCooldown.get(address);if(last!=null&&now-last<cooldown){tell(p,"rate-limited");return true;}
            if(accountsForIp(address)>=getConfig().getInt("settings.account.max-accounts-per-ip",3)&&!hasBypass(p,"account")){tell(p,"accounts-limit");return true;}
            registrationCooldown.put(address,now);
            if(register(p,args[0])){authenticated.add(id);cancelTimer(id);tell(p,"registered");audit("REGISTER_SUCCESS",p.getName(),address);notifyStaff("Cont nou creat: "+p.getName()+" ("+address+")");}else {audit("REGISTER_FAILURE",p.getName(),address);p.kickPlayer("Account registration failed. Please contact an administrator.");}
            return true;
        }
        if(command.getName().equalsIgnoreCase("login")) {
            if(authenticated.contains(id)){tell(p,"already-authenticated");return true;}
            if(getConfig().getBoolean("settings.premium-bypass.enabled",true) && id.version()==4){tell(p,"premium-no-auth");return true;}
            if(args.length!=1){tell(p,"usage-login");return true;}
            if(!accountExists(id)){tell(p,"not-registered");return true;}
            if(verify(id,args[0])){authenticated.add(id);attempts.remove(id);cancelTimer(id);tell(p,"logged-in");audit("LOGIN_SUCCESS",p.getName(),ip(p));}
            else {int count=attempts.merge(id,1,Integer::sum),max=getConfig().getInt("settings.login.max-attempts",5);audit("LOGIN_FAILURE",p.getName(),ip(p));if(count>=max){long sec=getConfig().getLong("settings.login.temporary-kick-seconds",300);notifyStaff("Posibil brute-force: "+p.getName()+" ("+ip(p)+"), "+count+" încercări.");p.kickPlayer(color(msg("kick-attempts").replace("{seconds}",String.valueOf(sec))));}else p.sendMessage(color(msg("wrong-password").replace("{remaining}",String.valueOf(max-count))));}
            return true;
        }
        return false;
    }
    private void cancelTimer(UUID id){BukkitTask t=loginTimers.remove(id);if(t!=null)t.cancel();}

    @EventHandler(priority=EventPriority.LOWEST) public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        String address=e.getAddress().getHostAddress();
        if(!getConfig().getBoolean("settings.ip-intelligence.enabled",true)||isIpBypassed(address,"ip-intelligence"))return;
        CacheEntry cached=vpnCache.get(address); boolean blocked;
        if(cached!=null&&cached.expires>System.currentTimeMillis()) blocked=cached.blocked;
        else {
            try {
                String endpoint=getConfig().getString("settings.ip-intelligence.endpoint","").replace("{ip}",URLEncoder.encode(address,StandardCharsets.UTF_8));
                HttpRequest request=HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofMillis(getConfig().getLong("settings.ip-intelligence.timeout-millis",3000))).GET().build();
                String body=http.send(request,HttpResponse.BodyHandlers.ofString()).body();
                boolean ok=body.contains("\"status\":\"success\"");
                boolean proxy=getConfig().getBoolean("settings.ip-intelligence.block-proxy",true)&&body.matches("(?s).*\\\"proxy\\\"\\s*:\\s*true.*");
                boolean hosting=getConfig().getBoolean("settings.ip-intelligence.block-hosting",true)&&body.matches("(?s).*\\\"hosting\\\"\\s*:\\s*true.*");
                blocked=ok&&(proxy||hosting);
                vpnCache.put(address,new CacheEntry(blocked,System.currentTimeMillis()+getConfig().getLong("settings.ip-intelligence.cache-seconds",1800)*1000L));
            } catch(Exception ex) {
                audit("IP_LOOKUP_ERROR",e.getName(),address);
                boolean failClosed=getConfig().getString("settings.ip-intelligence.fail-mode","open").equalsIgnoreCase("closed");
                if(failClosed)e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("api-failed")));
                return;
            }
        }
        if(blocked){audit("IP_BLOCKED",e.getName(),address);e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("vpn-blocked")));}
    }
    private void audit(String action,String player,String address) {
        if(!getConfig().getBoolean("settings.admin-security.audit-log",true))return;
        try {
            java.nio.file.Files.createDirectories(getDataFolder().toPath());
            String line=java.time.Instant.now()+" | "+action+" | "+player+" | "+address+System.lineSeparator();
            java.nio.file.Files.writeString(getDataFolder().toPath().resolve("security.log"),line,StandardCharsets.UTF_8,java.nio.file.StandardOpenOption.CREATE,java.nio.file.StandardOpenOption.APPEND);
        } catch(Exception ex){getLogger().warning("Could not write security audit log: "+ex.getMessage());}
    }
    private void notifyStaff(String message) {
        if(!getConfig().getBoolean("settings.admin-security.staff-alerts",true))return;
        String formatted=color("&8[&bHunter Security&8] &f"+message);
        for(Player staff:Bukkit.getOnlinePlayers())if(staff.hasPermission("dmdsecurity.alerts"))staff.sendMessage(formatted);
    }
    private boolean isIpBypassed(String address,String type){return getConfig().getStringList("settings.bypass.ips").stream().anyMatch(c->cidrContains(c,address));}
    private record CacheEntry(boolean blocked,long expires){}
}