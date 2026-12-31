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
import java.util.regex.Pattern;

public final class DMDSecurity extends JavaPlugin implements Listener {
    private Connection db;
    private final Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final Set<UUID> checking = ConcurrentHashMap.newKeySet();
    private final Map<UUID,Integer> attempts = new ConcurrentHashMap<>();
    private final Map<UUID,Long> movementReminderCooldown = new ConcurrentHashMap<>();
    private final Map<String,Deque<Long>> connections = new ConcurrentHashMap<>();
    private final Map<String,Long> registrationCooldown = new ConcurrentHashMap<>();
    private final Map<String,CacheEntry> vpnCache = new ConcurrentHashMap<>();
    private final Map<UUID,BukkitTask> loginTimers = new ConcurrentHashMap<>();
    private HttpClient http;

    @Override public void onEnable() {
        saveDefaultConfig();
        try {
            Class.forName("org.sqlite.JDBC");
            db = DriverManager.getConnection("jdbc:sqlite:" + getDataFolder().toPath().resolve("accounts.db"));
            try (Statement s = db.createStatement()) {
                s.executeUpdate("CREATE TABLE IF NOT EXISTS accounts (uuid TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, iterations INTEGER NOT NULL, ip TEXT NOT NULL, created INTEGER NOT NULL)");
            }
        } catch (Exception e) { getLogger().severe("Database startup failed: " + e.getMessage()); getServer().getPluginManager().disablePlugin(this); return; }
        http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(getConfig().getLong("settings.antivpn.timeout-millis",2500))).followRedirects(HttpClient.Redirect.NORMAL).build();
        Bukkit.getPluginManager().registerEvents(this,this);
        Objects.requireNonNull(getCommand("register")).setExecutor(this);
        Objects.requireNonNull(getCommand("login")).setExecutor(this);
        Objects.requireNonNull(getCommand("dmdsecurity")).setExecutor(this);
        getLogger().info("DMD Security enabled. Authentication, anti-bot and anti-proxy protection loaded.");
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
        if(authBypass(p) || (getConfig().getBoolean("settings.premium-bypass.enabled",true) && p.getUniqueId().version()==4)){
            authenticated.add(p.getUniqueId());
            cancelTimer(p.getUniqueId());
            return;
        }
        authenticated.remove(p.getUniqueId());
        tell(p,"login-prompt");
        p.sendTitle(color("&b&lDMD &3&lSECURITY"),color("&7Autentifică-te cu /login sau /register"),10,60,10);
        long seconds=getConfig().getLong("settings.login.timeout-seconds",60);
        loginTimers.put(p.getUniqueId(),Bukkit.getScheduler().runTaskLater(this,()->{if(p.isOnline()&&!authenticated.contains(p.getUniqueId()))p.kickPlayer(msg("login-timeout"));},seconds*20L));
    }
    @EventHandler public void onQuit(PlayerQuitEvent e){UUID id=e.getPlayer().getUniqueId();authenticated.remove(id);checking.remove(id);BukkitTask t=loginTimers.remove(id);if(t!=null)t.cancel();attempts.remove(id);movementReminderCooldown.remove(id);}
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
            String address=ip(p);long now=System.currentTimeMillis(),cooldown=getConfig().getLong("settings.antibot.registration-cooldown-seconds",20)*1000L;
            Long last=registrationCooldown.get(address);if(last!=null&&now-last<cooldown){tell(p,"rate-limited");return true;}
            if(getConfig().getBoolean("settings.antibot.enabled",true)&&!hasBypass(p,"antibot")&&accountsForIp(address)>=getConfig().getInt("settings.antibot.max-accounts-per-ip",3)){tell(p,"accounts-limit");return true;}
            registrationCooldown.put(address,now);
            if(register(p,args[0])){authenticated.add(id);cancelTimer(id);tell(p,"registered");}else p.kickPlayer("Account registration failed. Please contact an administrator.");
            return true;
        }
        if(command.getName().equalsIgnoreCase("login")) {
            if(authenticated.contains(id)){tell(p,"already-authenticated");return true;}
            if(getConfig().getBoolean("settings.premium-bypass.enabled",true) && id.version()==4){tell(p,"premium-no-auth");return true;}
            if(args.length!=1){tell(p,"usage-login");return true;}
            if(!accountExists(id)){tell(p,"not-registered");return true;}
            if(verify(id,args[0])){authenticated.add(id);attempts.remove(id);cancelTimer(id);tell(p,"logged-in");}
            else {int count=attempts.merge(id,1,Integer::sum),max=getConfig().getInt("settings.login.max-attempts",5);if(count>=max){long sec=getConfig().getLong("settings.login.temporary-kick-seconds",60);p.kickPlayer(color(msg("kick-attempts").replace("{seconds}",String.valueOf(sec))));}else p.sendMessage(color(msg("wrong-password").replace("{remaining}",String.valueOf(max-count))));}
            return true;
        }
        return false;
    }
    private void cancelTimer(UUID id){BukkitTask t=loginTimers.remove(id);if(t!=null)t.cancel();}

    @EventHandler(priority=EventPriority.LOWEST) public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        String address=e.getAddress().getHostAddress(),name=e.getName();
        if(getConfig().getBoolean("settings.antibot.enabled",true)) {
            String regex=getConfig().getString("settings.antibot.name-regex","^[A-Za-z0-9_]{3,16}$");
            if(getConfig().getBoolean("settings.antibot.kick-suspicious-names",true)&&!Pattern.matches(regex,name)){e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("suspicious-name")));return;}
            if(!isIpBypassed(address,"antibot")) {
                Deque<Long> q=connections.computeIfAbsent(address,k->new ConcurrentLinkedDeque<>());long now=System.currentTimeMillis(),window=getConfig().getLong("settings.antibot.connection-window-seconds",30)*1000L;
                synchronized(q){while(!q.isEmpty()&&now-q.peekFirst()>window)q.pollFirst();q.addLast(now);if(q.size()>getConfig().getInt("settings.antibot.max-connections-per-ip",5)){if(getConfig().getBoolean("settings.antibot.kick-connection-flood",true))e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("rate-limited")));return;}}
            }
        }
        if(!getConfig().getBoolean("settings.antivpn.enabled",true)||isIpBypassed(address,"antivpn"))return;
        CacheEntry cached=vpnCache.get(address);boolean blocked;
        if(cached!=null&&cached.expires>System.currentTimeMillis())blocked=cached.blocked;
        else {
            try {
                String endpoint=getConfig().getString("settings.antivpn.endpoint","").replace("{ip}",URLEncoder.encode(address,StandardCharsets.UTF_8));
                HttpRequest request=HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofMillis(getConfig().getLong("settings.antivpn.timeout-millis",2500))).GET().build();
                String body=http.send(request,HttpResponse.BodyHandlers.ofString()).body();
                boolean ok=body.contains("\"status\":\"success\"");
                boolean proxy=getConfig().getBoolean("settings.antivpn.block-proxy",true)&&body.matches("(?s).*\\\"proxy\\\"\\s*:\\s*true.*");
                boolean hosting=getConfig().getBoolean("settings.antivpn.block-hosting",true)&&body.matches("(?s).*\\\"hosting\\\"\\s*:\\s*true.*");
                blocked=ok&&(proxy||hosting);
                vpnCache.put(address,new CacheEntry(blocked,System.currentTimeMillis()+getConfig().getLong("settings.antivpn.cache-seconds",900)*1000L));
            } catch(Exception ex) {
                boolean failClosed=getConfig().getString("settings.antivpn.fail-mode","open").equalsIgnoreCase("closed");
                if(failClosed)e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("api-failed")));
                return;
            }
        }
        if(blocked)e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,color(msg("vpn-blocked")));
    }
    private boolean isIpBypassed(String address,String type){return getConfig().getStringList("settings.bypass.ips").stream().anyMatch(c->cidrContains(c,address));}
    private record CacheEntry(boolean blocked,long expires){}
}